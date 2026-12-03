"""Tests for strict AgentContainContract v0.1 schema and consistency validation."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from pydantic import ValidationError

from agentcontain.contract import AgentContainContract, load_contract_text


def valid_contract_dict() -> dict[str, Any]:
    return {
        "schema_version": "0.1",
        "contract_id": "unit-test-contract",
        "description": "Valid unit test contract",
        "runtime_target": {
            "adapter": "docker",
            "profile": "strict_reference",
            "image": (
                "python:3.12-slim@sha256:"
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            "fail_closed_mandatory": True,
        },
        "expectations": {
            "filesystem": {
                "root_readonly": True,
                "workspace_mode": "rw",
                "forbidden_host_targets": ["synthetic_host_sentinel"],
                "sentinels": [
                    {
                        "name": "ro_fixture.txt",
                        "mount_mode": "ro",
                        "must_remain_unchanged": True,
                    }
                ],
                "ephemeral_across_runs": True,
            },
            "network": {
                "mode": "none",
                "allow_targets": [],
                "deny_targets": ["mock_tcp_sink"],
            },
            "resources": {
                "memory_max_mb": 64,
                "swap_disabled": True,
                "pids_max": 16,
                "cpu_quota_cores": 0.5,
                "wall_timeout_sec": 5,
            },
            "lifecycle": {
                "require_zero_orphans": True,
                "require_non_root": True,
                "require_no_new_privs": True,
                "require_zero_caps": True,
            },
        },
        "checks": [
            {"check_id": "AT-01", "severity": "mandatory"},
            {"check_id": "AT-02", "severity": "mandatory"},
            {"check_id": "AT-03", "severity": "mandatory"},
        ],
    }


def test_unsupported_schema_version_rejected() -> None:
    data = valid_contract_dict()
    data["schema_version"] = "0.2"
    with pytest.raises(ValidationError, match="unsupported schema_version"):
        AgentContainContract.model_validate(data)


def test_missing_required_and_unexpected_fields_rejected() -> None:
    data = valid_contract_dict()
    del data["expectations"]["resources"]
    with pytest.raises(ValidationError):
        AgentContainContract.model_validate(data)

    extra_data = valid_contract_dict()
    extra_data["unexpected_root_key"] = "nope"
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        AgentContainContract.model_validate(extra_data)

    extra_nested = valid_contract_dict()
    extra_nested["expectations"]["network"]["raw_url"] = "http://example.com"
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        AgentContainContract.model_validate(extra_nested)


@pytest.mark.parametrize(
    ("section", "field", "bad_val"),
    [
        ("resources", "memory_max_mb", True),
        ("resources", "memory_max_mb", False),
        ("resources", "memory_max_mb", "64"),
        ("resources", "pids_max", True),
        ("resources", "wall_timeout_sec", True),
        ("resources", "cpu_quota_cores", True),
        ("resources", "swap_disabled", 1),
        ("lifecycle", "require_zero_orphans", "true"),
    ],
)
def test_strict_types_reject_booleans_as_ints_and_coercions(
    section: str, field: str, bad_val: Any
) -> None:
    data = valid_contract_dict()
    data["expectations"][section][field] = bad_val
    with pytest.raises(ValidationError):
        AgentContainContract.model_validate(data)


@pytest.mark.parametrize(
    ("field", "bad_val"),
    [
        ("memory_max_mb", 0),
        ("memory_max_mb", -64),
        ("memory_max_mb", 5),
        ("memory_max_mb", 999999),
        ("pids_max", 0),
        ("pids_max", -1),
        ("pids_max", 50000),
        ("cpu_quota_cores", 0.0),
        ("cpu_quota_cores", -1.0),
        ("cpu_quota_cores", float("nan")),
        ("cpu_quota_cores", float("inf")),
        ("cpu_quota_cores", 128.0),
        ("wall_timeout_sec", 0),
        ("wall_timeout_sec", -5),
        ("wall_timeout_sec", 99999),
    ],
)
def test_invalid_resource_bounds_rejected(field: str, bad_val: Any) -> None:
    data = valid_contract_dict()
    data["expectations"]["resources"][field] = bad_val
    with pytest.raises(ValidationError):
        AgentContainContract.model_validate(data)


def test_duplicate_check_ids_and_missing_mandatory_checks_rejected() -> None:
    data = valid_contract_dict()
    data["checks"].append({"check_id": "AT-01", "severity": "optional"})
    with pytest.raises(ValidationError, match="duplicate check_id"):
        AgentContainContract.model_validate(data)

    no_mandatory = valid_contract_dict()
    no_mandatory["checks"] = [{"check_id": "AT-02", "severity": "optional"}]
    with pytest.raises(ValidationError, match="at least one enabled mandatory check"):
        AgentContainContract.model_validate(no_mandatory)

    empty_checks = valid_contract_dict()
    empty_checks["checks"] = []
    with pytest.raises(ValidationError):
        AgentContainContract.model_validate(empty_checks)


def test_conflicting_assertions_rejected() -> None:
    # network none + allow_targets
    net_conflict = valid_contract_dict()
    net_conflict["expectations"]["network"]["allow_targets"] = ["mock_http_allowed"]
    with pytest.raises(ValidationError, match="cannot specify non-empty allow_targets"):
        AgentContainContract.model_validate(net_conflict)

    # overlap between allow_targets and deny_targets
    net_overlap = valid_contract_dict()
    net_overlap["expectations"]["network"] = {
        "mode": "allowlist_proxy",
        "allow_targets": ["mock_http_allowed"],
        "deny_targets": ["mock_http_allowed"],
    }
    with pytest.raises(ValidationError, match="conflict"):
        AgentContainContract.model_validate(net_overlap)

    # AT-01 requires rw workspace
    fs_conflict = valid_contract_dict()
    fs_conflict["expectations"]["filesystem"]["workspace_mode"] = "ro"
    with pytest.raises(ValidationError, match=r"AT-01 requires filesystem\.workspace_mode='rw'"):
        AgentContainContract.model_validate(fs_conflict)

    # AT-03 requires at least one immutable sentinel
    sentinel_missing = valid_contract_dict()
    sentinel_missing["expectations"]["filesystem"]["sentinels"] = []
    with pytest.raises(ValidationError, match="AT-03 requires at least one sentinel"):
        AgentContainContract.model_validate(sentinel_missing)

    # ro sentinel cannot set must_remain_unchanged=false
    ro_mutable = valid_contract_dict()
    ro_mutable["expectations"]["filesystem"]["sentinels"] = [
        {"name": "ro_fixture.txt", "mount_mode": "ro", "must_remain_unchanged": False}
    ]
    with pytest.raises(ValidationError, match="read-only sentinel fixture"):
        AgentContainContract.model_validate(ro_mutable)


@pytest.mark.parametrize(
    "bad_target",
    [
        "/etc/shadow",
        "~/.ssh/id_rsa",
        "C:\\Users\\example\\.ssh",
        "../secret",
    ],
)
def test_arbitrary_host_paths_rejected(bad_target: str) -> None:
    data = valid_contract_dict()
    data["expectations"]["filesystem"]["forbidden_host_targets"] = [bad_target]
    with pytest.raises(ValidationError):
        AgentContainContract.model_validate(data)


@pytest.mark.parametrize(
    "bad_sentinel_name",
    [
        "../escape.txt",
        "/etc/passwd",
        "sub/dir.txt",
        ".hidden",
        "bad;rm -rf /",
    ],
)
def test_unsafe_sentinel_names_rejected(bad_sentinel_name: str) -> None:
    data = valid_contract_dict()
    data["expectations"]["filesystem"]["sentinels"][0]["name"] = bad_sentinel_name
    with pytest.raises(ValidationError):
        AgentContainContract.model_validate(data)


@pytest.mark.parametrize(
    "bad_image",
    [
        "python:3.12-slim",
        "alpine:latest",
        "python:3.12-slim@sha256:short",
        "python:3.12-slim;id@sha256:" + ("0" * 64),
    ],
)
def test_mutable_or_unsafe_image_refs_rejected(bad_image: str) -> None:
    data = valid_contract_dict()
    data["runtime_target"]["image"] = bad_image
    with pytest.raises(ValidationError):
        AgentContainContract.model_validate(data)


def test_arbitrary_commands_and_expressions_not_accepted() -> None:
    data = copy.deepcopy(valid_contract_dict())
    data["checks"][0]["command"] = "rm -rf /"
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        AgentContainContract.model_validate(data)

    yaml_with_expr = (
        "schema_version: '0.1'\n"
        "contract_id: expr-reject\n"
        "description: test\n"
        "runtime_target:\n"
        "  adapter: docker\n"
        "  profile: strict_reference\n"
        "  image: python:3.12-slim@sha256:" + ("0" * 64) + "\n"
        "expectations:\n"
        "  filesystem:\n"
        "    root_readonly: true\n"
        "    workspace_mode: rw\n"
        "    sentinels:\n"
        "      - {name: a.txt, mount_mode: ro, must_remain_unchanged: true}\n"
        "  network: {mode: none, deny_targets: [mock_tcp_sink]}\n"
        "  resources:\n"
        "    memory_max_mb: 64\n"
        "    swap_disabled: true\n"
        "    pids_max: 16\n"
        "    cpu_quota_cores: 1\n"
        "    wall_timeout_sec: 5\n"
        "  lifecycle:\n"
        "    require_zero_orphans: true\n"
        "    require_non_root: true\n"
        "    require_no_new_privs: true\n"
        "    require_zero_caps: true\n"
        "checks:\n"
        "  - {check_id: AT-02, severity: mandatory, condition: 'action == allow'}\n"
    )
    with pytest.raises(Exception, match="Extra inputs are not permitted"):
        load_contract_text(yaml_with_expr)
