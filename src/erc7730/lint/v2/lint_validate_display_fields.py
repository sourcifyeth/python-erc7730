"""
V2 linter that validates display fields against reference ABIs fetched from Sourcify.

In v2, ABI and EIP-712 schemas are NOT embedded in the descriptor. Instead:
  - For contract context: fetch ABI from Sourcify, validate display field paths match ABI params,
    and check selector exhaustiveness. Without a reference ABI, the paths are still validated with the parameter
    names of the format key.
  - For EIP-712 context: no schema to validate against (no-op).
"""

import json
import re
from collections.abc import Sequence
from typing import Any, final, override

from pydantic_string_url import HttpUrl

from erc7730.common import client
from erc7730.common.abi import Functions, compute_signature, get_functions, parse_signature, signature_to_selector
from erc7730.common.output import OutputAdder
from erc7730.lint.v2 import ERC7730Linter
from erc7730.lint.v2.path_schemas import compute_format_schema_paths
from erc7730.model.abi import Component, Function, InputOutput
from erc7730.model.input.v2.descriptor import InputERC7730Descriptor
from erc7730.model.paths import DataPath, DataPathElement, Field
from erc7730.model.paths.path_ops import data_path_starts_with, to_absolute
from erc7730.model.paths.path_parser import to_path
from erc7730.model.paths.path_schemas import compute_abi_schema_paths, data_path_to_schema_path
from erc7730.model.resolved.v2.context import ResolvedContractContext, ResolvedDeployment, ResolvedEIP712Context
from erc7730.model.resolved.v2.descriptor import ResolvedERC7730Descriptor
from erc7730.model.resolved.v2.display import ResolvedFormat

type Parameter = InputOutput | Component

# A `{path}` placeholder of an interpolated intent. `{{` and `}}` are literal braces, removed before the search.
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")


@final
class ValidateDisplayFieldsLinter(ERC7730Linter):
    """
    Validates display fields against reference ABIs fetched from Sourcify.

    For contract context:
      - Fetches ABI from Sourcify for each deployment, and reports deployments not exposing the same functions
      - Validates that display field paths exist in the ABI (once per distinct reference ABI)
      - Validates the data paths of the `{placeholders}` of `interpolatedIntent` in the same way
      - Without a reference ABI for a format (unknown selector, contract not verified), validates these paths with
        the parameter names of the format key alone
      - Notes the format key parameters that have no name, because no path and no check applies to them
      - Validates that all ABI function params have display fields
      - Checks that all selectors in the ABI have corresponding display formats

    For EIP-712 context:
      - No schema available in v2 resolved model, so no validation is performed
    """

    def __init__(self, require_verified: bool = False) -> None:
        """
        :param require_verified: report a contract that is not verified on Sourcify as an error instead of a warning
            (as well as a reference ABI that could not be fetched, for instance because of a rate limit)
        """
        self.require_verified = require_verified

    @override
    def lint(
        self, input_descriptor: InputERC7730Descriptor, descriptor: ResolvedERC7730Descriptor, out: OutputAdder
    ) -> None:
        match descriptor.context:
            case ResolvedEIP712Context():
                pass  # no schema to validate against in v2
            case ResolvedContractContext():
                self._validate_contract_display_fields(input_descriptor, descriptor, out)

    def _validate_contract_display_fields(
        self, input_descriptor: InputERC7730Descriptor, descriptor: ResolvedERC7730Descriptor, out: OutputAdder
    ) -> None:
        context = descriptor.context
        if not isinstance(context, ResolvedContractContext):
            return

        declared_abis_by_selector = self._parse_declared_abis(input_descriptor)
        self._note_parameters_without_name(declared_abis_by_selector, out)

        if (deployments := context.contract.deployments) is None:
            self._validate_paths_with_format_keys(descriptor, declared_abis_by_selector, out)
            return

        # Fetch the reference ABI of every deployment, and group deployments exposing the same functions, so that
        # each distinct ABI is validated once and deployments diverging from the others are reported
        groups: dict[str, tuple[Functions, list[ResolvedDeployment]]] = {}
        for deployment in deployments:
            skipped = "display fields will not be validated against ABI"
            unverified = out.error if self.require_verified else out.warning
            unsupported = out.error if self.require_verified else out.info
            failed = out.error if self.require_verified else out.warning
            try:
                abis = client.get_contract_abis(deployment.chainId, deployment.address)
            except client.ProxyImplementationNotVerifiedError as e:
                unverified(title="Proxy implementation not verified", message=f"{e}, {skipped}")
                continue
            except client.ContractNotVerifiedError as e:
                unverified(title="Contract not verified", message=f"{e}, {skipped}")
                continue
            except client.ChainNotSupportedError as e:
                unsupported(title="Chain not supported", message=f"{e}, {skipped}")
                continue
            except Exception as e:
                failed(
                    title="Could not fetch ABI",
                    message=f"Fetching reference ABI for chain id {deployment.chainId} failed, {skipped}: {e}",
                )
                continue

            reference_abis = get_functions(abis)
            groups.setdefault(self._external_abi_key(reference_abis), (reference_abis, []))[1].append(deployment)

        if len(groups) > 1:
            out.warning(
                title="Deployment ABIs differ",
                message="The reference ABIs of the deployments do not all expose the same functions, display fields "
                "are validated against each distinct reference ABI: "
                + "; ".join(", ".join(f"{d.chainId}:{d.address}" for d in ds) for _, ds in groups.values()),
            )

        for reference_abis, group_deployments in groups.values():
            explorer_url = client.get_contract_explorer_url(group_deployments[0].chainId, group_deployments[0].address)
            self._validate_display_fields(descriptor, declared_abis_by_selector, reference_abis, explorer_url, out)

        if not groups:
            # No reference ABI at all: the format keys still say which paths exist
            self._validate_paths_with_format_keys(descriptor, declared_abis_by_selector, out)

    @classmethod
    def _external_abi_key(cls, reference_abis: Functions) -> str:
        """
        Compute a key identifying the functions as seen by a caller of the contract.

        Compiler details such as internal types, or legacy fields, are left out, so that deployments compiled from
        slightly different sources but exposing the same functions are grouped together.

        :param reference_abis: functions of a reference ABI
        :return: key equal for two ABIs exposing the same functions
        """
        return json.dumps(
            {
                selector: {
                    "name": abi.name,
                    "inputs": [cls._external_parameter(param) for param in abi.inputs or []],
                    "outputs": [cls._external_parameter(param) for param in abi.outputs or []],
                    "stateMutability": abi.stateMutability,
                }
                for selector, abi in sorted(reference_abis.functions.items())
            }
        )

    @classmethod
    def _external_parameter(cls, param: InputOutput | Component) -> dict[str, Any]:
        return {
            "name": param.name,
            "type": param.type,
            "components": [cls._external_parameter(component) for component in param.components or []],
        }

    def _validate_display_fields(
        self,
        descriptor: ResolvedERC7730Descriptor,
        declared_abis_by_selector: dict[str, Function],
        reference_abis: Functions,
        explorer_url: HttpUrl,
        out: OutputAdder,
    ) -> None:
        # Validate display field paths against ABI paths
        for selector, fmt in descriptor.display.formats.items():
            if selector not in reference_abis.functions:
                out.warning(
                    title="Unknown selector",
                    message=f"Selector {selector} in display formats not found in reference ABI (see {explorer_url}). "
                    f"This could indicate a custom function or a stale descriptor.",
                )
                # The format key still says which paths exist
                if (declared_abi := declared_abis_by_selector.get(selector)) is not None:
                    self._validate_paths_with_format_key(selector, fmt, declared_abi, out)
                continue

            # Paths refer to the parameter names of the format key, which can differ from the reference ABI names
            abi = reference_abis.functions[selector]
            declared_abi = self._declared_reference_abi(abi, declared_abis_by_selector.get(selector))
            declared_paths = compute_abi_schema_paths(declared_abi)

            # Check for display fields referencing non-existent ABI paths.
            # A format path is valid if it matches a declared path exactly OR is a prefix of one
            # (e.g. defining a field for an array root covers all nested elements).
            # A path that uses a reference ABI name is invalid: wallets resolve paths with the names of the format
            # key only.
            covering_paths: set[DataPath] = set()
            for path in compute_format_schema_paths(fmt).data_paths:
                if self._path_exists(path, declared_paths):
                    covering_paths.add(path)
                    continue
                out.error(
                    title="Invalid display field",
                    message=f"A display field is defined for `{path}`, but it does not exist in function "
                    f"{selector} ABI (see {explorer_url}). "
                    + self._invalid_path_hint(path, abi.inputs, declared_abi.inputs),
                )

            # The placeholders of the interpolated intent are paths too, with the same names
            for placeholder, path in self._placeholder_paths(fmt):
                if not self._path_exists(path, declared_paths):
                    out.error(
                        title="Invalid interpolated intent",
                        message=f"The interpolated intent has the placeholder `{{{placeholder}}}`, but `{path}` does "
                        f"not exist in function {selector} ABI (see {explorer_url}). "
                        + self._invalid_path_hint(path, abi.inputs, declared_abi.inputs),
                    )

            # Check for ABI paths without corresponding display fields.
            # A path is covered if it matches a format path exactly OR a format path is a prefix of it
            # (e.g. a field defined for an array root covers all descendant paths).
            for path in declared_paths - covering_paths:
                if not any(data_path_starts_with(path, fmt_path) for fmt_path in covering_paths):
                    out.warning(
                        title="Missing display field",
                        message=f"No display field is defined for path `{path}` in function {selector} "
                        f"(see {explorer_url}).",
                    )

        # Check selector exhaustiveness: all ABI functions should have display formats
        for selector, abi in reference_abis.functions.items():
            if selector not in descriptor.display.formats:
                out.warning(
                    title="Missing display format",
                    message=f"Function {compute_signature(abi)} (selector: {selector}) exists in reference ABI "
                    f"(see {explorer_url}) but has no display format defined in the descriptor.",
                )

    def _validate_paths_with_format_keys(
        self, descriptor: ResolvedERC7730Descriptor, declared_abis_by_selector: dict[str, Function], out: OutputAdder
    ) -> None:
        """
        Validate the data paths of all formats with the parameter names of their format keys alone.

        This is the check that needs no reference ABI. A format whose key is a selector declares no name, and is
        skipped.
        """
        for selector, fmt in descriptor.display.formats.items():
            if (declared_abi := declared_abis_by_selector.get(selector)) is not None:
                self._validate_paths_with_format_key(selector, fmt, declared_abi, out)

    def _validate_paths_with_format_key(
        self, selector: str, fmt: ResolvedFormat, declared_abi: Function, out: OutputAdder
    ) -> None:
        """
        Validate the data paths of a format with the parameter names of its format key alone.

        Wallets resolve paths with the names of the format key only, so a path to a name that the key does not have
        is invalid, whatever the contract is. No missing display field is reported, as the reference ABI is unknown.

        :param selector: selector of the function
        :param fmt: resolved format of the function
        :param declared_abi: ABI declared by the descriptor format key
        :param out: output adder
        """
        declared_paths = compute_abi_schema_paths(self._declared_reference_abi(declared_abi, declared_abi))
        hint = "Paths refer to the parameter names of the format key. Please check the field path is valid."
        for path in compute_format_schema_paths(fmt).data_paths:
            if not self._path_exists(path, declared_paths):
                out.error(
                    title="Invalid display field",
                    message=f"A display field is defined for `{path}`, but it does not exist in the format key of "
                    f"function {selector}. {hint}",
                )
        for placeholder, path in self._placeholder_paths(fmt):
            if not self._path_exists(path, declared_paths):
                out.error(
                    title="Invalid interpolated intent",
                    message=f"The interpolated intent has the placeholder `{{{placeholder}}}`, but `{path}` does not "
                    f"exist in the format key of function {selector}. {hint}",
                )

    @classmethod
    def _placeholder_paths(cls, fmt: ResolvedFormat) -> list[tuple[str, DataPath]]:
        """
        Get the data paths of the `{placeholders}` of the interpolated intent of a format.

        A placeholder that is a container path (`{@.value}`) or that is not a path refers to no parameter, and is
        left out. A relative data path is relative to the root of the structured data.

        :param fmt: resolved format of the function
        :return: text and absolute schema path of each placeholder that is a data path
        """
        if fmt.interpolatedIntent is None:
            return []
        paths: list[tuple[str, DataPath]] = []
        text = fmt.interpolatedIntent.replace("{{", "").replace("}}", "")
        for placeholder in _PLACEHOLDER.findall(text):
            try:
                path = to_path(placeholder.strip())
            except Exception:
                continue  # not a path: out of the scope of this check
            if isinstance(path, DataPath) and isinstance(absolute := to_absolute(path), DataPath):
                paths.append((placeholder, data_path_to_schema_path(absolute)))
        return paths

    @classmethod
    def _note_parameters_without_name(cls, declared_abis_by_selector: dict[str, Function], out: OutputAdder) -> None:
        """
        Note the format key parameters, and tuple components, that have no name.

        A parameter may have no name if no path refers to it. No display field can then be defined for it, and the
        missing display field warning does not apply to it, so the author gets a note instead.

        :param declared_abis_by_selector: ABI functions declared by the format keys, by selector
        :param out: output adder
        """

        def without_name(parameters: Sequence[Parameter] | None, parent: str | None) -> list[str]:
            found: list[str] = []
            for index, parameter in enumerate(parameters or [], start=1):
                if parameter.name in ("", "_"):
                    what = f"parameter {index}" if parent is None else f"component {index} of `{parent}`"
                    found.append(f"{what} (`{parameter.type}`)")
                    continue  # no path gets to its components either
                found.extend(without_name(parameter.components, parameter.name))
            return found

        for selector, declared_abi in declared_abis_by_selector.items():
            if found := without_name(declared_abi.inputs, None):
                out.info(
                    title="Parameter without a name",
                    message=f"The format key of function {compute_signature(declared_abi)} (selector: {selector}) "
                    f"gives no name to: {', '.join(found)}. No path can refer to it, and no display field is "
                    "checked for it.",
                )

    @classmethod
    def _parse_declared_abis(cls, input_descriptor: InputERC7730Descriptor) -> dict[str, Function]:
        """
        Parse the function signatures declared as display format keys, indexed by selector.

        Format keys that are already selectors declare no parameter name, and are skipped. The input descriptor is
        loaded with its includes merged, so the format keys of included files are parsed too.

        :param input_descriptor: input descriptor the linted descriptor was resolved from
        :return: declared ABI functions, by selector
        """
        declared_abis: dict[str, Function] = {}
        for format_id in input_descriptor.display.formats:
            if format_id.startswith("0x"):
                continue
            try:
                declared_abi = parse_signature(format_id)
            except ValueError:
                continue  # invalid signatures are reported by the resolution step
            declared_abis[signature_to_selector(compute_signature(declared_abi))] = declared_abi
        return declared_abis

    @classmethod
    def _declared_reference_abi(cls, abi: Function, declared_abi: Function | None) -> Function:
        """
        Rename the parameters of the reference ABI with the names declared in the format key.

        Parameters are matched by position, recursively for tuple components. A parameter has no name, and thus no
        path, if the format key gives it no name (the signature parser then names it `_`). A parameter keeps its
        reference ABI name if the types differ.

        :param abi: reference ABI of the function, as fetched from the explorer
        :param declared_abi: ABI declared by the descriptor format key, if it was a signature and not a selector
        :return: the reference ABI, with the parameter names of the format key
        """
        if declared_abi is None:
            return abi
        return abi.model_copy(update={"inputs": cls._declared_parameters(abi.inputs, declared_abi.inputs)})

    @classmethod
    def _declared_parameters(
        cls, parameters: Sequence[Parameter] | None, declared_parameters: Sequence[Parameter] | None
    ) -> list[Any] | None:
        if parameters is None:
            return None
        if declared_parameters is None or len(parameters) != len(declared_parameters):
            return list(parameters)
        renamed: list[Parameter] = []
        for parameter, declared in zip(parameters, declared_parameters, strict=True):
            if parameter.type != declared.type:
                renamed.append(parameter)
                continue
            renamed.append(
                parameter.model_copy(
                    update={
                        "name": "" if declared.name in ("", "_") else declared.name,
                        "components": cls._declared_parameters(parameter.components, declared.components),
                    }
                )
            )
        return renamed

    @classmethod
    def _invalid_path_hint(
        cls,
        path: DataPath,
        parameters: Sequence[Parameter] | None,
        declared_parameters: Sequence[Parameter] | None,
    ) -> str:
        """
        Explain how to correct an invalid data path.

        A path that uses the reference ABI names gets a specific hint, because the name exists in the contract.

        :param path: invalid data path
        :param parameters: parameters of the reference ABI
        :param declared_parameters: the same parameters, with the names of the format key
        :return: hint for the error message
        """
        default = "Please check the field path is valid."
        if not path.absolute:
            return default
        elements: list[DataPathElement] = []
        for element in path.elements:
            if not isinstance(element, Field):
                elements.append(element)
                continue
            if parameters is None or declared_parameters is None:
                return default
            index = next((i for i, p in enumerate(parameters) if p.name and p.name == element.identifier), None)
            if index is None:
                return default
            declared = declared_parameters[index]
            if not declared.name:
                return (
                    f"`{element.identifier}` is a parameter name of the reference ABI, and the format key gives this "
                    "parameter no name. Paths refer to the parameter names of the format key: add the name to the key."
                )
            elements.append(Field(identifier=declared.name))
            parameters, declared_parameters = parameters[index].components, declared.components
        return (
            "The path uses a parameter name of the reference ABI. Paths refer to the parameter names of the format "
            f"key: use `{DataPath(absolute=True, elements=elements)}`."
        )

    @classmethod
    def _path_exists(cls, path: DataPath, paths: set[DataPath]) -> bool:
        """
        Check that a path matches one of the paths exactly, or is a prefix of one.

        :param path: data path to check
        :param paths: valid data paths
        :return: True if the path is valid
        """
        return path in paths or any(data_path_starts_with(p, path) for p in paths)
