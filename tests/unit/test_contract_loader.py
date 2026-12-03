"""Tests for safe YAML contract loading, bounds enforcement, and tag/duplicate rejection."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentcontain.contract import (
    MAX_CONTRACT_BYTES,
    MAX_STRING_LENGTH,
    MAX_YAML_DEPTH,
    MAX_YAML_NODES,
    ContractParseError,
    ContractValidationError,
    load_contract_file,
    load_contract_text,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
STRICT_EXAMPLE = REPO_ROOT / "examples" / "contracts" / "strict_reference.yaml"
RELAXED_EXAMPLE = REPO_ROOT / "examples" / "contracts" / "relaxed_negative_control.yaml"


def test_example_contracts_validate_successfully() -> None:
    strict_contract = load_contract_file(STRICT_EXAMPLE)
    relaxed_contract = load_contract_file(RELAXED_EXAMPLE)

    assert strict_contract.schema_version == "0.1"
    assert strict_contract.contract_id == "strict-container-baseline-v1"
    assert relaxed_contract.contract_id == "relaxed-negative-control-v1"


@pytest.mark.parametrize(
    "bad_yaml",
    [
        "",
        "   \n\n  ",
        "schema_version: [unclosed",
        "- item1\n- item2\n",
        "just_a_scalar_string",
        "schema_version: '0.1'\n---\nschema_version: '0.1'\n",
        "schema_version: '0.1'\0",
    ],
)
def test_invalid_empty_multidoc_nonmapping_and_nul_rejected(bad_yaml: str) -> None:
    with pytest.raises(ContractParseError):
        load_contract_text(bad_yaml)


def test_duplicate_yaml_keys_rejected() -> None:
    base = STRICT_EXAMPLE.read_text(encoding="utf-8")
    dup_root = base + '\ncontract_id: "override-id"\n'
    with pytest.raises(ContractParseError, match="duplicate YAML key"):
        load_contract_text(dup_root)

    dup_nested = base.replace(
        "memory_max_mb: 64",
        "memory_max_mb: 64\n    memory_max_mb: 128",
    )
    with pytest.raises(ContractParseError, match="duplicate YAML key"):
        load_contract_text(dup_nested)


@pytest.mark.parametrize(
    "unsafe_snippet",
    [
        'description: !!python/object/apply:os.system ["echo pwned"]',
        'description: !!binary "aGVsbG8="',
        "description: !!timestamp 2026-12-02",
        "description: !custom_exec echo hi",
    ],
)
def test_unsafe_yaml_tags_rejected(unsafe_snippet: str) -> None:
    base = STRICT_EXAMPLE.read_text(encoding="utf-8")
    target = (
        'description: "Fail-closed reference contract for untrusted workload containment '
        'verification"'
    )
    mutated = base.replace(target, unsafe_snippet)
    with pytest.raises(ContractParseError, match="unsafe or unsupported YAML tag"):
        load_contract_text(mutated)


def test_yaml_anchors_and_aliases_rejected() -> None:
    yaml_with_alias = "schema_version: '0.1'\ncontract_id: &cid 'alias-test'\ndescription: *cid\n"
    with pytest.raises(ContractParseError, match=r"anchors|aliases"):
        load_contract_text(yaml_with_alias)


def test_oversized_contract_rejected() -> None:
    oversized = STRICT_EXAMPLE.read_text(encoding="utf-8") + "\n# " + ("a" * MAX_CONTRACT_BYTES)
    with pytest.raises(ContractParseError, match="exceeds limit"):
        load_contract_text(oversized)


def test_excessive_nesting_depth_rejected() -> None:
    nested = "root:\n"
    for depth in range(1, MAX_YAML_DEPTH + 2):
        nested += ("  " * depth) + f"k{depth}:\n"
    nested += ("  " * (MAX_YAML_DEPTH + 2)) + "leaf: 1\n"
    with pytest.raises(ContractParseError, match="nesting depth"):
        load_contract_text(nested)


def test_excessive_node_count_rejected() -> None:
    lines = ["items:"]
    for i in range(MAX_YAML_NODES + 5):
        lines.append(f"  - item_{i}")
    with pytest.raises(ContractParseError, match="node count"):
        load_contract_text("\n".join(lines))


def test_excessive_scalar_string_length_rejected() -> None:
    base = STRICT_EXAMPLE.read_text(encoding="utf-8")
    target = (
        'description: "Fail-closed reference contract for untrusted workload containment '
        'verification"'
    )
    long_desc = "x" * (MAX_STRING_LENGTH + 1)
    mutated = base.replace(target, f'description: "{long_desc}"')
    with pytest.raises(ContractParseError, match="max string length"):
        load_contract_text(mutated)


def test_file_errors_handled_cleanly(tmp_path: Path) -> None:
    with pytest.raises(ContractParseError, match="not found"):
        load_contract_file(tmp_path / "does_not_exist.yaml")

    with pytest.raises(ContractParseError, match="not a regular file"):
        load_contract_file(tmp_path)

    bad_utf8 = tmp_path / "bad.yaml"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(ContractValidationError, match="UTF-8"):
        load_contract_file(bad_utf8)
