"""
V2 linter that validates contract display format keys use canonical Solidity type names.

In v2, a contract ``display.formats`` key is a function signature with parameter names, for example
``transfer(address to,uint256 value)``. Per the ERC-7730 specification:

    Keys MUST use canonical Solidity type names: ``uint256``, ``bytes32``, ``address``, ``bool``, tuple syntax
    ``(…)``, dynamic arrays ``type[]``, and fixed arrays ``type[N]``. Aliases (e.g., ``uint``) are NOT permitted

The function selector is the hash of the signature with the canonical type names. A key such as
``withdraw(uint wad)`` hashes to the selector of the text ``withdraw(uint)``, which is not the selector of the
function ``withdraw(uint256)``: a wallet that hashes the key as it is written never matches the function.

Canonical type names, from the Solidity ABI specification
(https://docs.soliditylang.org/en/latest/abi-spec.html#types)::

    uint<M>, int<M>              0 < M <= 256, M % 8 == 0
    bytes<M>                     0 < M <= 32
    fixed<M>x<N>, ufixed<M>x<N>  8 <= M <= 256, M % 8 == 0, 0 < N <= 80
    address, bool, function, bytes, string

A tuple is written ``(…)`` in a key, and its components are validated one by one.
"""

import re
from collections.abc import Sequence
from typing import final, override

from erc7730.common.abi import parse_signature
from erc7730.common.output import OutputAdder
from erc7730.lint.v2 import ERC7730Linter
from erc7730.model.abi import Component, InputOutput
from erc7730.model.input.v2.descriptor import InputERC7730Descriptor
from erc7730.model.resolved.v2.context import ResolvedContractContext
from erc7730.model.resolved.v2.descriptor import ResolvedERC7730Descriptor

NON_CANONICAL_TYPE_TITLE = "Non-canonical type in format key"

# Solidity type aliases, with the canonical type name each one stands for. `byte` was an alias of `bytes1` before
# Solidity 0.8.0.
_ALIASES = {
    "uint": "uint256",
    "int": "int256",
    "ufixed": "ufixed128x18",
    "fixed": "fixed128x18",
    "byte": "bytes1",
}

# canonical types that have no size
_UNSIZED_TYPES = {"address", "bool", "function", "bytes", "string"}

# array suffixes, to strip from a type reference to get its base type
_ARRAY_SUFFIX_PATTERN = re.compile(r"(?:\[[0-9]*\])+$")


def _is_canonical_type(type_name: str) -> bool:
    """Whether a type name is a canonical elementary type of the Solidity ABI specification.

    :param type_name: the base type name, without array suffixes
    :return: True if the type name is canonical
    """
    if type_name in _UNSIZED_TYPES:
        return True
    if (match := re.fullmatch(r"u?int([1-9][0-9]{0,2})", type_name)) is not None:
        return (size := int(match.group(1))) <= 256 and size % 8 == 0
    if (match := re.fullmatch(r"bytes([1-9][0-9]?)", type_name)) is not None:
        return int(match.group(1)) <= 32
    if (match := re.fullmatch(r"u?fixed([1-9][0-9]{0,2})x([1-9][0-9]?)", type_name)) is not None:
        return (size := int(match.group(1))) <= 256 and size % 8 == 0 and int(match.group(2)) <= 80
    return False


def validate_contract_key(key: str, out: OutputAdder) -> None:
    """Validate a contract display format key uses canonical Solidity type names.

    Emits an error for each parameter (or tuple component) whose type is not canonical:
    * an alias (``uint``, ``int``, ``fixed``, ``ufixed``, ``byte``), also with array suffixes: the message gives the
      canonical type name to use,
    * any other name that is not a type of the Solidity ABI specification (``uint7``, ``bytes33``, a contract, enum
      or struct name, ...).

    A key that is a selector declares no type, and is skipped. So is a key that is not a valid signature: the
    resolution step reports it.

    :param key: the ``display.formats`` key to validate
    :param out: output adder
    """
    if key.startswith("0x"):
        return
    try:
        function = parse_signature(key)
    except ValueError:
        return  # invalid signatures are reported by the resolution step
    _validate_parameters(key, function.inputs, out)


def _validate_parameters(key: str, parameters: Sequence[InputOutput | Component] | None, out: OutputAdder) -> None:
    """Validate the types of the parameters of a format key, recursively for tuple components."""
    for parameter in parameters or []:
        if parameter.components is not None:
            _validate_parameters(key, parameter.components, out)
            continue

        base_type = _ARRAY_SUFFIX_PATTERN.sub("", parameter.type)
        if _is_canonical_type(base_type):
            continue

        subject = "An unnamed parameter" if parameter.name in ("", "_") else f'Parameter "{parameter.name}"'
        if (canonical_type := _ALIASES.get(base_type)) is not None:
            arrays = parameter.type[len(base_type) :]
            out.error(
                title=NON_CANONICAL_TYPE_TITLE,
                message=f'{subject} of display format key "{key}" has type "{parameter.type}". "{base_type}" is an '
                f'alias of "{canonical_type}", and aliases are not permitted in format keys: use '
                f'"{canonical_type}{arrays}". The function selector is computed from "{canonical_type}", so a tool '
                f"that hashes the key as written gets another selector.",
            )
        else:
            out.error(
                title=NON_CANONICAL_TYPE_TITLE,
                message=f'{subject} of display format key "{key}" has type "{parameter.type}", and "{base_type}" is '
                f"not a canonical Solidity type name. Use the type that the ABI of the function gives: uint8 to "
                f"uint256, int8 to int256, bytes1 to bytes32, address, bool, bytes, string, function, fixed<M>x<N>, "
                f'ufixed<M>x<N>, or "(…)" for a tuple. For instance, a contract is an address, an enum is a uint8 '
                f"and a struct is a tuple.",
            )


@final
class ValidateContractKeysLinter(ERC7730Linter):
    """
    Validates that contract display format keys use canonical Solidity type names.

    Only applies to contract contexts: for EIP-712 contexts, format keys are ``encodeType`` strings. The keys are
    read from the input descriptor, as resolution reduces them to selectors.
    """

    @override
    def lint(
        self, input_descriptor: InputERC7730Descriptor, descriptor: ResolvedERC7730Descriptor, out: OutputAdder
    ) -> None:
        if not isinstance(descriptor.context, ResolvedContractContext):
            return
        for key in input_descriptor.display.formats:
            validate_contract_key(key, out)
