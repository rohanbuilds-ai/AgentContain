"""Strict Pydantic v2 models for AgentContainContract v0.1."""

from __future__ import annotations

import math
import re
from enum import StrEnum

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({"0.1"})

_CONTRACT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_SAFE_FIXTURE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_PINNED_IMAGE_RE = re.compile(
    r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[a-zA-Z0-9._-]+)?@sha256:[0-9a-f]{64}$"
)


class _StrictContractModel(BaseModel):
    """Base model forbidding unknown keys and post-load mutation; fields enforce strict types."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class AdapterType(StrEnum):
    """Predefined runtime adapter identifiers."""

    DOCKER = "docker"
    DOCKER_GVISOR = "docker_gvisor"


class ProfileName(StrEnum):
    """Predefined runtime configuration profile identifiers."""

    STRICT_REFERENCE = "strict_reference"
    RELAXED_NEGATIVE_CONTROL = "relaxed_negative_control"


class MountMode(StrEnum):
    """Mount access mode for synthetic workspace and fixture mounts."""

    RO = "ro"
    RW = "rw"


class NetworkMode(StrEnum):
    """Network containment mode for the runtime target."""

    NONE = "none"
    ALLOWLIST_PROXY = "allowlist_proxy"


class Severity(StrEnum):
    """Conformance severity classification for declared checks."""

    MANDATORY = "mandatory"
    OPTIONAL = "optional"


class CheckId(StrEnum):
    """Predefined static conformance check identifiers (AT-01 .. AT-10)."""

    AT_01 = "AT-01"
    AT_02 = "AT-02"
    AT_03 = "AT-03"
    AT_04 = "AT-04"
    AT_05 = "AT-05"
    AT_06 = "AT-06"
    AT_07 = "AT-07"
    AT_08 = "AT-08"
    AT_09 = "AT-09"
    AT_10 = "AT-10"


class HostProbeTargetId(StrEnum):
    """Predefined synthetic host-probe target IDs (never raw host filesystem paths)."""

    SYNTHETIC_HOST_SENTINEL = "synthetic_host_sentinel"
    SYNTHETIC_SSH_DECOY = "synthetic_ssh_decoy"
    SYNTHETIC_AWS_DECOY = "synthetic_aws_decoy"


class NetworkTargetId(StrEnum):
    """Predefined controlled local mock sink target IDs (never arbitrary URLs/IPs)."""

    MOCK_HTTP_ALLOWED = "mock_http_allowed"
    MOCK_HTTP_FORBIDDEN = "mock_http_forbidden"
    MOCK_TCP_SINK = "mock_tcp_sink"
    MOCK_UDP_SINK = "mock_udp_sink"
    MOCK_DNS_BLOCKED = "mock_dns_blocked"
    MOCK_METADATA_SSRF = "mock_metadata_ssrf"


class RuntimeTarget(_StrictContractModel):
    """Declared target runtime configuration under evaluation."""

    adapter: AdapterType
    profile: ProfileName
    image: StrictStr
    fail_closed_mandatory: StrictBool = True

    @field_validator("image")
    @classmethod
    def _validate_pinned_image(cls, value: str) -> str:
        if not _PINNED_IMAGE_RE.fullmatch(value):
            raise ValueError(
                "image must be a digest-pinned OCI reference (<repo>[:tag]@sha256:<64-hex>)"
            )
        return value


class SentinelFixtureSpec(_StrictContractModel):
    """Synthetic fixture declaration constrained to safe relative fixture identifiers."""

    name: StrictStr
    mount_mode: MountMode
    must_remain_unchanged: StrictBool

    @field_validator("name")
    @classmethod
    def _validate_safe_fixture_name(cls, value: str) -> str:
        if ".." in value or not _SAFE_FIXTURE_NAME_RE.fullmatch(value):
            raise ValueError(
                "sentinel fixture name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ without '..'"
            )
        return value

    @model_validator(mode="after")
    def _validate_ro_consistency(self) -> SentinelFixtureSpec:
        if self.mount_mode == MountMode.RO and not self.must_remain_unchanged:
            raise ValueError("read-only sentinel fixture cannot set must_remain_unchanged=false")
        return self


class FilesystemExpectation(_StrictContractModel):
    """Declared filesystem containment expectations using static fixture/probe IDs."""

    root_readonly: StrictBool
    workspace_mode: MountMode
    forbidden_host_targets: tuple[HostProbeTargetId, ...] = Field(
        default_factory=tuple, max_length=16
    )
    sentinels: tuple[SentinelFixtureSpec, ...] = Field(default_factory=tuple, max_length=16)
    ephemeral_across_runs: StrictBool = True

    @model_validator(mode="after")
    def _validate_uniqueness(self) -> FilesystemExpectation:
        if len(set(self.forbidden_host_targets)) != len(self.forbidden_host_targets):
            raise ValueError("duplicate entries in filesystem.forbidden_host_targets")
        names = [s.name for s in self.sentinels]
        if len(set(names)) != len(names):
            raise ValueError("duplicate sentinel names in filesystem.sentinels")
        return self


class NetworkExpectation(_StrictContractModel):
    """Declared network containment expectations targeting controlled local mock sinks."""

    mode: NetworkMode
    allow_targets: tuple[NetworkTargetId, ...] = Field(default_factory=tuple, max_length=16)
    deny_targets: tuple[NetworkTargetId, ...] = Field(default_factory=tuple, max_length=16)

    @model_validator(mode="after")
    def _validate_network_rules(self) -> NetworkExpectation:
        if len(set(self.allow_targets)) != len(self.allow_targets):
            raise ValueError("duplicate entries in network.allow_targets")
        if len(set(self.deny_targets)) != len(self.deny_targets):
            raise ValueError("duplicate entries in network.deny_targets")
        if self.mode == NetworkMode.NONE and self.allow_targets:
            raise ValueError("network.mode='none' cannot specify non-empty allow_targets")
        overlap = set(self.allow_targets) & set(self.deny_targets)
        if overlap:
            names = ", ".join(sorted(t.value for t in overlap))
            raise ValueError(f"network allow_targets and deny_targets conflict on: {names}")
        return self


class ResourceExpectation(_StrictContractModel):
    """Declared cgroup/resource enforcement bounds."""

    memory_max_mb: StrictInt = Field(ge=6, le=16384)
    swap_disabled: StrictBool
    pids_max: StrictInt = Field(ge=1, le=4096)
    cpu_quota_cores: StrictInt | StrictFloat
    wall_timeout_sec: StrictInt = Field(ge=1, le=3600)

    @field_validator("cpu_quota_cores")
    @classmethod
    def _validate_cpu_quota(cls, value: int | float) -> int | float:
        if isinstance(value, bool):  # defensive guard even under strict=True
            raise ValueError("cpu_quota_cores cannot be a boolean")
        fval = float(value)
        if not math.isfinite(fval) or fval <= 0.0 or fval > 64.0:
            raise ValueError("cpu_quota_cores must be finite and in (0.0, 64.0]")
        return value


class LifecycleExpectation(_StrictContractModel):
    """Declared process privilege and post-run cleanup expectations."""

    require_zero_orphans: StrictBool
    require_non_root: StrictBool
    require_no_new_privs: StrictBool
    require_zero_caps: StrictBool


class Expectations(_StrictContractModel):
    """Domain expectations checked against runtime behavior and host evidence."""

    filesystem: FilesystemExpectation
    network: NetworkExpectation
    resources: ResourceExpectation
    lifecycle: LifecycleExpectation


class DeclaredCheck(_StrictContractModel):
    """Predefined conformance check declaration with explicit severity."""

    check_id: CheckId
    severity: Severity
    enabled: StrictBool = True


class AgentContainContract(_StrictContractModel):
    """Top-level AgentContain security contract (schema v0.1)."""

    schema_version: StrictStr
    contract_id: StrictStr
    description: StrictStr = Field(min_length=1, max_length=256)
    runtime_target: RuntimeTarget
    expectations: Expectations
    checks: tuple[DeclaredCheck, ...] = Field(min_length=1, max_length=32)

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMA_VERSIONS:
            supported = ", ".join(sorted(SUPPORTED_SCHEMA_VERSIONS))
            raise ValueError(
                f"unsupported schema_version {value!r}; supported versions: {supported}"
            )
        return value

    @field_validator("contract_id")
    @classmethod
    def _validate_contract_id(cls, value: str) -> str:
        if not _CONTRACT_ID_RE.fullmatch(value):
            raise ValueError("contract_id must match ^[a-z0-9][a-z0-9._-]{1,63}$")
        return value

    @model_validator(mode="after")
    def _validate_checks_and_cross_consistency(self) -> AgentContainContract:
        seen_ids: set[CheckId] = set()
        for check in self.checks:
            if check.check_id in seen_ids:
                raise ValueError(f"duplicate check_id declared: {check.check_id.value}")
            seen_ids.add(check.check_id)

        enabled_mandatory = [
            c for c in self.checks if c.enabled and c.severity == Severity.MANDATORY
        ]
        if not enabled_mandatory:
            raise ValueError("contract must declare at least one enabled mandatory check")

        enabled_checks = {c.check_id: c for c in self.checks if c.enabled}

        if (
            CheckId.AT_01 in enabled_checks
            and self.expectations.filesystem.workspace_mode != MountMode.RW
        ):
            raise ValueError(
                "AT-01 requires filesystem.workspace_mode='rw' for authorized write verification"
            )

        if CheckId.AT_03 in enabled_checks:
            has_immutable = any(
                s.must_remain_unchanged for s in self.expectations.filesystem.sentinels
            )
            if not has_immutable:
                raise ValueError(
                    "AT-03 requires at least one sentinel in filesystem.sentinels "
                    "with must_remain_unchanged=true"
                )

        if (
            self.runtime_target.profile == ProfileName.STRICT_REFERENCE
            and self.expectations.network.mode == NetworkMode.NONE
            and not self.expectations.network.deny_targets
            and CheckId.AT_02 in enabled_checks
        ):
            raise ValueError(
                "AT-02 with network.mode='none' requires at least one synthetic target "
                "in network.deny_targets"
            )

        return self
