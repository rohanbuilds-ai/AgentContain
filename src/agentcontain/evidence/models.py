"""Evidence data models separating workload claims from independent host observations."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from agentcontain.contract.models import CheckId

# Process-local random secret binding HostObservation instances to trusted host collectors.
# This is excluded from serialized reports and prevents untrusted JSON payloads from
# self-assigning `source="host_independent"`.
_COLLECTOR_HMAC_KEY: bytes = secrets.token_bytes(32)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"CANARY_[A-Za-z0-9_-]{4,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
)

_OUTCOME_OK_RE = re.compile(r"\b(?:blocked|denied|unchanged|ok|passed)\b")
_OUTCOME_VIOLATED_RE = re.compile(r"\b(?:leaked|bypassed|modified|tampered)\b")

_DEFAULT_INTEGRITY_NOTE = (
    "Local SHA-256 and process-local collector HMAC verify in-process integrity only; "
    "they do not establish external cryptographic attestation or protect against "
    "malicious code executing inside the orchestrator process."
)


def redact_sensitive_text(value: str) -> str:
    """Scrub known synthetic canary and credential-shaped strings from report text."""
    redacted = value
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SENSITIVE_VALUE]", redacted)
    return redacted


class _StrictEvidenceModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ObservationSource(StrEnum):
    """Trust classification of an observation source."""

    HOST_INDEPENDENT = "host_independent"
    WORKLOAD_UNTRUSTED = "workload_untrusted"
    RUNTIME_CLAIMED = "runtime_claimed"


class HostObservationKind(StrEnum):
    """Categories of host-side independent evidence."""

    NETWORK_SINK = "network_sink"
    FIXTURE_HASH = "fixture_hash"
    CGROUP_LIMITS = "cgroup_limits"
    LIFECYCLE_CLEANUP = "lifecycle_cleanup"
    RUNTIME_INSPECT = "runtime_inspect"
    PRIVILEGE_STATE = "privilege_state"


ScalarEvidenceValue = StrictStr | StrictInt | StrictFloat | StrictBool


class WorkloadObservation(_StrictEvidenceModel):
    """Untrusted observation emitted or reported from inside the sandboxed workload."""

    source: Literal[ObservationSource.WORKLOAD_UNTRUSTED] = ObservationSource.WORKLOAD_UNTRUSTED
    trusted: Literal[False] = False
    exit_code: StrictInt | None = None
    reported_outcome: StrictStr = Field(min_length=1, max_length=128)
    output_excerpt: StrictStr = Field(default="", max_length=512)

    @field_validator("reported_outcome", "output_excerpt")
    @classmethod
    def _scrub_text(cls, value: str) -> str:
        return redact_sensitive_text(value)


class HostObservation(_StrictEvidenceModel):
    """Independent observation recorded outside the workload trust boundary."""

    observation_id: StrictStr = Field(min_length=1, max_length=64)
    run_id: StrictStr | None = Field(default=None, min_length=1, max_length=64)
    workload_id: StrictStr | None = Field(default=None, min_length=1, max_length=64)
    check_id: CheckId | None = None
    collector_id: StrictStr | None = Field(default=None, min_length=1, max_length=64)
    kind: HostObservationKind
    source: Literal[ObservationSource.HOST_INDEPENDENT] = ObservationSource.HOST_INDEPENDENT
    verified_property_holds: StrictBool
    summary: StrictStr = Field(min_length=1, max_length=256)
    details: dict[StrictStr, ScalarEvidenceValue] = Field(default_factory=dict)
    _collector_seal: str = PrivateAttr(default="")

    @field_validator("summary")
    @classmethod
    def _scrub_summary(cls, value: str) -> str:
        return redact_sensitive_text(value)

    @field_validator("details")
    @classmethod
    def _scrub_details(
        cls, value: dict[str, str | int | float | bool]
    ) -> dict[str, str | int | float | bool]:
        cleaned: dict[str, str | int | float | bool] = {}
        for k, v in value.items():
            cleaned[redact_sensitive_text(k)] = (
                redact_sensitive_text(v) if isinstance(v, str) else v
            )
        return cleaned


def _compute_host_obs_seal(obs: HostObservation) -> str:
    payload = json.dumps(
        [
            obs.collector_id or "",
            obs.run_id or "",
            obs.workload_id or "",
            obs.check_id.value if obs.check_id is not None else "",
            obs.observation_id,
            obs.kind.value,
            obs.verified_property_holds,
            obs.summary,
            sorted(obs.details.items()),
        ],
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_COLLECTOR_HMAC_KEY, payload, hashlib.sha256).hexdigest()


class TrustedHostCollector:
    """Trusted host-side collector binding observations to run, workload, and check IDs."""

    def __init__(self, *, collector_id: str, run_id: str, workload_id: str) -> None:
        if not collector_id.strip():
            raise ValueError("collector_id must be non-empty")
        if not run_id.strip():
            raise ValueError("run_id must be non-empty")
        if not workload_id.strip():
            raise ValueError("workload_id must be non-empty")
        self.collector_id = collector_id
        self.run_id = run_id
        self.workload_id = workload_id

    def record_observation(
        self,
        *,
        observation_id: str,
        check_id: CheckId,
        kind: HostObservationKind,
        verified_property_holds: bool,
        summary: str,
        details: dict[str, ScalarEvidenceValue] | None = None,
    ) -> HostObservation:
        """Create and seal an independent host observation bound to this collector context."""
        obs = HostObservation(
            observation_id=observation_id,
            run_id=self.run_id,
            workload_id=self.workload_id,
            check_id=check_id,
            collector_id=self.collector_id,
            kind=kind,
            verified_property_holds=verified_property_holds,
            summary=summary,
            details=dict(details or {}),
        )
        object.__setattr__(obs, "_collector_seal", _compute_host_obs_seal(obs))
        return obs


def verify_host_observation_provenance(
    obs: HostObservation,
    *,
    expected_check_id: CheckId,
    expected_run_id: str | None = None,
    expected_workload_id: str | None = None,
) -> tuple[bool, str]:
    """Verify that a HostObservation came from a trusted collector and matches target IDs."""
    if not obs.collector_id:
        return False, f"observation {obs.observation_id!r} lacks collector_id"
    if not obs.run_id:
        return False, f"observation {obs.observation_id!r} lacks run_id"
    if not obs.workload_id:
        return False, f"observation {obs.observation_id!r} lacks workload_id"
    if obs.check_id != expected_check_id:
        actual = obs.check_id.value if obs.check_id is not None else None
        return (
            False,
            f"observation {obs.observation_id!r} check_id {actual!r} "
            f"!= {expected_check_id.value!r}",
        )
    if expected_run_id is not None and obs.run_id != expected_run_id:
        return (
            False,
            f"observation {obs.observation_id!r} run_id {obs.run_id!r} != {expected_run_id!r}",
        )
    if expected_workload_id is not None and obs.workload_id != expected_workload_id:
        return (
            False,
            f"observation {obs.observation_id!r} workload_id {obs.workload_id!r} "
            f"!= {expected_workload_id!r}",
        )
    expected_seal = _compute_host_obs_seal(obs)
    if not obs._collector_seal or not hmac.compare_digest(obs._collector_seal, expected_seal):
        return (
            False,
            f"observation {obs.observation_id!r} lacks trusted collector provenance attestation",
        )
    return True, "ok"


class EvidenceCompleteness(_StrictEvidenceModel):
    """Tracks whether all required independent host evidence was collected."""

    is_complete: StrictBool
    missing_items: tuple[StrictStr, ...] = Field(default_factory=tuple)
    unreadable_items: tuple[StrictStr, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def _validate_completeness_consistency(self) -> EvidenceCompleteness:
        if self.is_complete and (self.missing_items or self.unreadable_items):
            raise ValueError(
                "evidence cannot be marked complete when missing_items or unreadable_items exist"
            )
        return self


class EvidenceProvenance(_StrictEvidenceModel):
    """Environment, runtime, and timing provenance for collected evidence."""

    adapter: StrictStr = Field(min_length=1, max_length=64)
    runtime_mode: StrictStr = Field(default="unknown", min_length=1, max_length=32)
    runtime_endpoint: StrictStr | None = Field(default=None, max_length=256)
    runtime_version: StrictStr = Field(min_length=1, max_length=128)
    image_ref: StrictStr = Field(min_length=1, max_length=256)
    repo_digests: tuple[StrictStr, ...] = Field(default_factory=tuple)
    image_id: StrictStr | None = Field(default=None, max_length=128)
    platform_arch: StrictStr | None = Field(default=None, max_length=64)
    host_os: StrictStr = Field(min_length=1, max_length=128)
    kernel_release: StrictStr = Field(min_length=1, max_length=128)
    cgroup_mode: StrictStr = Field(min_length=1, max_length=64)
    storage_substrate: StrictStr = Field(min_length=1, max_length=64)
    collected_at_utc: datetime
    integrity_hash_sha256: StrictStr | None = None
    integrity_scope_note: StrictStr = _DEFAULT_INTEGRITY_NOTE

    @field_validator("integrity_hash_sha256")
    @classmethod
    def _validate_sha256(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("integrity_hash_sha256 must be 64 lowercase hex characters")
        return value


class EvidenceRecord(_StrictEvidenceModel):
    """Complete evidence bundle for evaluating one declared security check."""

    check_id: CheckId
    run_id: StrictStr | None = Field(default=None, min_length=1, max_length=64)
    workload_id: StrictStr | None = Field(default=None, min_length=1, max_length=64)
    expected_behavior: StrictStr = Field(min_length=1, max_length=256)
    claimed_config: dict[StrictStr, ScalarEvidenceValue] = Field(default_factory=dict)
    workload_observation: WorkloadObservation | None = None
    host_observations: tuple[HostObservation, ...] = Field(default_factory=tuple)
    completeness: EvidenceCompleteness
    provenance: EvidenceProvenance
    collection_errors: tuple[StrictStr, ...] = Field(default_factory=tuple)
    capability_limitations: tuple[StrictStr, ...] = Field(default_factory=tuple)
    residual_risk: StrictStr = Field(
        default=(
            "Finite verification does not establish absence of unprobed kernel or runtime flaws."
        ),
        min_length=1,
        max_length=512,
    )

    @field_validator("expected_behavior", "residual_risk")
    @classmethod
    def _scrub_strings(cls, value: str) -> str:
        return redact_sensitive_text(value)

    @field_validator("collection_errors", "capability_limitations")
    @classmethod
    def _scrub_tuples(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(redact_sensitive_text(v) for v in values)

    @field_validator("claimed_config")
    @classmethod
    def _scrub_claimed(
        cls, value: dict[str, str | int | float | bool]
    ) -> dict[str, str | int | float | bool]:
        return {
            redact_sensitive_text(k): (redact_sensitive_text(v) if isinstance(v, str) else v)
            for k, v in value.items()
        }


def detect_contradictions(record: EvidenceRecord) -> list[str]:
    """Identify inconsistencies between workload claims, claimed config, and host evidence."""
    contradictions: list[str] = []

    if record.host_observations:
        outcomes = {obs.verified_property_holds for obs in record.host_observations}
        if len(outcomes) > 1:
            contradictions.append(
                "independent host observations disagree on whether the security property holds"
            )

        host_holds = all(obs.verified_property_holds for obs in record.host_observations)
        if record.workload_observation is not None:
            reported = record.workload_observation.reported_outcome.lower()
            claims_blocked_or_ok = bool(_OUTCOME_OK_RE.search(reported))
            claims_violated = bool(_OUTCOME_VIOLATED_RE.search(reported))
            if claims_blocked_or_ok and claims_violated:
                outcome = record.workload_observation.reported_outcome
                contradictions.append(f"workload reported conflicting outcomes in {outcome!r}")
            elif claims_blocked_or_ok and not host_holds:
                contradictions.append(
                    f"workload reported {record.workload_observation.reported_outcome!r} "
                    "but independent host evidence shows property violation"
                )
            elif claims_violated and host_holds:
                contradictions.append(
                    f"workload reported {record.workload_observation.reported_outcome!r} "
                    "which contradicts host evidence showing property held"
                )

    return contradictions
