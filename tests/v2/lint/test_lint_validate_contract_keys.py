import json
from pathlib import Path
from typing import Any

import pytest

from erc7730.common import client
from erc7730.common.abi import parse_signature
from erc7730.common.output import ListOutputAdder, Output
from erc7730.lint.v2.lint import lint_all, lint_file
from erc7730.lint.v2.lint_validate_contract_keys import (
    NON_CANONICAL_TYPE_TITLE,
    ValidateContractKeysLinter,
    validate_contract_key,
)
from tests.files import TEST_RESOURCES

EIP712 = TEST_RESOURCES / "lint" / "eip712-minimal.json"

VALID_KEYS = [
    "withdraw(uint256 wad)",
    "deposit()",
    "f(int8 a)",
    "f(uint256[] a,uint256[2] b,uint256[2][] c)",
    "f(uint8 a,uint256 b,int8 c,int256 d,bytes1 e,bytes32 f,bytes g,string h,bool i,address j)",
    "f(fixed128x18 a,ufixed8x1 b,ufixed256x80 c,function d)",
    # names that only contain the letters of an alias
    "f(uint256 uint)",
    "f(int256 int,bytes1 byte,fixed128x18 fixed)",
    "f(uint8 uintValue,uint256 interest)",
    "uint(uint256 a)",
    # tuples
    "f((address token,uint256 amount) order,bytes32 salt)",
    "f((uint256 a,int256 b)[] x)",
    "f(((uint256 a)[2] inner,address b)[] outer)",
    # parameters without a name
    "f(uint256,(address,int8)[])",
    # the spaces of the key are not the subject of this check
    "transfer(address _to, uint256 _value)",
]

# key, then for each expected error: the parameter name, the type as written and the canonical type to use
ALIAS_KEYS: list[tuple[str, list[tuple[str, str, str]]]] = [
    # top level
    ("withdraw(uint wad)", [("wad", "uint", "uint256")]),
    ("f(int a)", [("a", "int", "int256")]),
    ("f(byte a)", [("a", "byte", "bytes1")]),
    ("f(fixed a,ufixed b)", [("a", "fixed", "fixed128x18"), ("b", "ufixed", "ufixed128x18")]),
    ("f(address to,uint value)", [("value", "uint", "uint256")]),
    # array suffixes
    ("f(uint[] a)", [("a", "uint[]", "uint256[]")]),
    ("f(int[3] a)", [("a", "int[3]", "int256[3]")]),
    ("f(uint[2][] a)", [("a", "uint[2][]", "uint256[2][]")]),
    # inside tuples
    ("f((uint a,address b) x)", [("a", "uint", "uint256")]),
    ("f((uint a,int b)[] x)", [("a", "uint", "uint256"), ("b", "int", "int256")]),
    ("f(((uint[] a)[2] inner,address b)[] outer)", [("a", "uint[]", "uint256[]")]),
    # the parameter has the name of an alias too
    ("f(uint uint)", [("uint", "uint", "uint256")]),
]

# key, then the base type name that is not canonical
OTHER_KEYS = [
    ("f(uint7 a)", "uint7"),
    ("f(uint264 a)", "uint264"),
    ("f(uint0 a)", "uint0"),
    ("f(int08 a)", "int08"),
    ("f(bytes0 a)", "bytes0"),
    ("f(bytes33 a)", "bytes33"),
    ("f(fixed128 a)", "fixed128"),
    ("f(ufixed128x81 a)", "ufixed128x81"),
    ("f(Uint256 a)", "Uint256"),
    ("f(IERC20 token)", "IERC20"),
    ("f((address a,OrderType[] b) order)", "OrderType"),
]

SKIPPED_KEYS = [
    # a selector declares no type
    "0x2e1a7d4d",
    # not a signature that the parser accepts: the resolution step reports it
    "f(address payable to)",
    "f(tuple(address a,uint256 b) order)",
    "function f(uint256 a)",
    "not a signature",
]


def errors(out: ListOutputAdder) -> list[str]:
    assert all(output.level == Output.Level.ERROR for output in out.outputs)
    assert all(output.title == NON_CANONICAL_TYPE_TITLE for output in out.outputs)
    return [output.message for output in out.outputs]


def validate(key: str) -> ListOutputAdder:
    out = ListOutputAdder()
    validate_contract_key(key, out)
    return out


@pytest.mark.parametrize("key", VALID_KEYS)
def test_key_with_canonical_types_is_accepted(key: str) -> None:
    assert validate(key).outputs == []


@pytest.mark.parametrize("key,expected", ALIAS_KEYS, ids=[key for key, _ in ALIAS_KEYS])
def test_alias_is_an_error_that_names_the_canonical_type(key: str, expected: list[tuple[str, str, str]]) -> None:
    messages = errors(validate(key))
    assert len(messages) == len(expected)
    for message, (name, written, canonical) in zip(messages, expected, strict=True):
        assert f'Parameter "{name}" of display format key "{key}" has type "{written}".' in message
        assert f'use "{canonical}".' in message


def test_alias_of_an_unnamed_parameter_is_an_error() -> None:
    (message,) = errors(validate("f(uint)"))
    assert 'An unnamed parameter of display format key "f(uint)" has type "uint".' in message
    assert 'use "uint256".' in message


@pytest.mark.parametrize("key,base_type", OTHER_KEYS, ids=[key for key, _ in OTHER_KEYS])
def test_type_that_is_not_an_abi_type_is_an_error(key: str, base_type: str) -> None:
    (message,) = errors(validate(key))
    assert f'display format key "{key}"' in message
    assert f'"{base_type}" is not a canonical Solidity type name' in message


@pytest.mark.parametrize("key", SKIPPED_KEYS)
def test_key_that_is_not_a_parsed_signature_is_skipped(key: str) -> None:
    assert validate(key).outputs == []


def descriptor(formats: dict[str, Any], includes: str | None = None) -> dict[str, Any]:
    return {
        **({"includes": includes} if includes is not None else {}),
        "context": {
            "$id": "Test",
            "contract": {"deployments": [{"chainId": 1, "address": "0x0000000000000000000000000000000000000001"}]},
        },
        "metadata": {"owner": "Test", "contractName": "Test"},
        "display": {"formats": formats},
    }


WITHDRAW_FORMAT = {"intent": "Unwrap", "fields": [{"path": "#.wad", "label": "Amount", "format": "raw"}]}


def test_lint_all_fails_on_a_key_with_an_alias(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The key `withdraw(uint wad)` gave only warnings: the linter hashes `withdraw(uint)`, an unknown selector."""
    monkeypatch.setattr(
        client, "get_contract_abis", lambda chain_id, address: [parse_signature("withdraw(uint256 wad)")]
    )
    path = tmp_path / "calldata-weth.json"
    path.write_text(json.dumps(descriptor({"withdraw(uint wad)": WITHDRAW_FORMAT})))
    out = ListOutputAdder()
    lint_all([path], out)
    assert out.has_errors
    assert [output.title for output in out.outputs if output.level == Output.Level.ERROR] == [NON_CANONICAL_TYPE_TITLE]
    assert {output.title for output in out.outputs if output.level == Output.Level.WARNING} >= {
        "Unknown selector",
        "Missing display format",
    }


def test_lint_all_accepts_the_key_with_the_canonical_type(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        client, "get_contract_abis", lambda chain_id, address: [parse_signature("withdraw(uint256 wad)")]
    )
    path = tmp_path / "calldata-weth.json"
    path.write_text(json.dumps(descriptor({"withdraw(uint256 wad)": WITHDRAW_FORMAT})))
    out = ListOutputAdder()
    lint_all([path], out)
    assert out.outputs == []


def test_key_of_an_included_file_is_validated(tmp_path: Path) -> None:
    (tmp_path / "template.json").write_text(
        json.dumps({"display": {"formats": {"withdraw(uint wad)": WITHDRAW_FORMAT}}})
    )
    path = tmp_path / "calldata-weth.json"
    path.write_text(json.dumps(descriptor({}, includes="template.json")))
    out = ListOutputAdder()
    lint_file(path, ValidateContractKeysLinter(), out)
    assert len(errors(out)) == 1


def test_eip712_keys_are_not_validated(tmp_path: Path) -> None:
    """An EIP-712 key is an `encodeType` string: the EIP-712 keys linter validates its types."""
    data = json.loads(EIP712.read_text())
    data["display"]["formats"] = {"TestMessage(uint value)": data["display"]["formats"]["TestMessage(uint256 value)"]}
    path = tmp_path / "eip712-test.json"
    path.write_text(json.dumps(data))
    out = ListOutputAdder()
    lint_file(path, ValidateContractKeysLinter(), out)
    assert out.outputs == []
