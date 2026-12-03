"""Conformance report models with deterministic JSON serialization and redaction."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr

from agentcontain import __version__
from agentcontain.contract.models import AgentContainContract, CheckId, Severity
from agentcontain.evidence.cgroup_collector import CgroupDelta, CgroupSnapshot
from agentcontain.evidence.models import (
    EvidenceProvenance,
    EvidenceRecord,
    HostObservation,
    ScalarEvidenceValue,
    WorkloadObservation,
)
from agentcontain.verdict.evaluator import (
    CheckEvaluation,
    VerdictStatus,
    VerdictSummary,
    aggregate_evaluations,
    reconcile_contract_evaluations,
)


class _StrictReportModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ContractReference(_StrictReportModel):
    """Identifies the exact validated contract evaluated in a report."""

    schema_version: StrictStr
    contract_id: StrictStr
    profile: StrictStr | None = None
    contract_sha256: StrictStr


class PositiveControlReportEntry(_StrictReportModel):
    """Records whether a calibration positive control verified detector readiness."""

    control_id: StrictStr
    passed: StrictBool
    summary: StrictStr


class CleanupReportSummary(_StrictReportModel):
    """Independently verified teardown status across containers, networks, and fixtures."""

    all_resources_removed: StrictBool
    remaining_resources: tuple[StrictStr, ...] = Field(default_factory=tuple)
    operator_instructions: tuple[StrictStr, ...] = Field(default_factory=tuple)


class ResourceConfigObservation(_StrictReportModel):
    """Separates contract, daemon-reported, and kernel-visible resource settings."""

    contract_memory_max_mb: StrictInt
    contract_swap_disabled: StrictBool
    contract_pids_max: StrictInt
    contract_cpu_quota_cores: StrictFloat
    daemon_memory_bytes: StrictInt | None = None
    daemon_memory_swap_bytes: StrictInt | None = None
    daemon_pids_limit: StrictInt | None = None
    daemon_nano_cpus: StrictInt | None = None
    kernel_memory_max: StrictStr | None = None
    kernel_memory_swap_max: StrictStr | None = None
    kernel_pids_max: StrictStr | None = None
    kernel_cpu_max: StrictStr | None = None
    enforcement_status: StrictStr


class ResourceSubsystemReportEntry(_StrictReportModel):
    """Sanitized report view of one cgroup v2 resource controller experiment."""

    subsystem: StrictStr
    verdict: VerdictStatus
    expected_property: StrictStr
    requested_config: dict[StrictStr, ScalarEvidenceValue]
    daemon_config: dict[StrictStr, ScalarEvidenceValue]
    kernel_config: dict[StrictStr, ScalarEvidenceValue]
    baseline_snapshot: CgroupSnapshot | None = None
    final_snapshot: CgroupSnapshot | None = None
    delta: CgroupDelta | None = None
    measurement_duration_ms: StrictFloat
    positive_control_passed: StrictBool
    positive_control_summary: StrictStr
    negative_control_calibrated: StrictBool | None = None
    negative_control_summary: StrictStr | None = None
    cleanup_confirmed: StrictBool
    reason: StrictStr
    limitations: tuple[StrictStr, ...] = Field(default_factory=tuple)


class ResourceEnforcementSummary(_StrictReportModel):
    """Aggregate M4 AT-04 resource enforcement results and laboratory ceilings."""

    aggregate_verdict: VerdictStatus
    evidence_origin: StrictStr
    safety_ceilings: dict[StrictStr, ScalarEvidenceValue]
    subsystems: tuple[ResourceSubsystemReportEntry, ...]
    claim_limitations: tuple[StrictStr, ...] = Field(default_factory=tuple)


class CheckReportEntry(_StrictReportModel):
    """Per-check entry keeping claimed config, observations, evidence, and verdict distinct."""

    check_id: CheckId
    severity: Severity
    expected_behavior: StrictStr
    claimed_config: dict[StrictStr, ScalarEvidenceValue]
    workload_observation: WorkloadObservation | None
    host_observations: tuple[HostObservation, ...]
    evidence_complete: bool
    contradictions: tuple[StrictStr, ...]
    verdict: VerdictStatus
    reason: StrictStr
    residual_risk: StrictStr


class ConformanceReport(_StrictReportModel):
    """Top-level normalized conformance report (schema v0.1)."""

    schema_version: StrictStr = "0.1"
    agentcontain_version: StrictStr = __version__
    run_id: StrictStr = Field(min_length=1, max_length=64)
    generated_at_utc: datetime
    duration_ms: StrictFloat | None = None
    contract: ContractReference
    provenance: EvidenceProvenance
    overall_verdict: VerdictStatus
    exit_code: StrictInt = Field(ge=0, le=4)
    reason: StrictStr
    summary: VerdictSummary
    optional_non_passing: tuple[CheckId, ...] = Field(default_factory=tuple)
    unsupported_capabilities: tuple[StrictStr, ...] = Field(default_factory=tuple)
    positive_controls: tuple[PositiveControlReportEntry, ...] = Field(default_factory=tuple)
    resource_config_observation: ResourceConfigObservation | None = None
    resource_enforcement: ResourceEnforcementSummary | None = None
    cleanup_outcome: CleanupReportSummary | None = None
    claim_limitations: tuple[StrictStr, ...] = Field(default_factory=tuple)
    checks: tuple[CheckReportEntry, ...]


def build_conformance_report(
    *,
    run_id: str,
    contract: AgentContainContract,
    contract_raw_text: str,
    provenance: EvidenceProvenance,
    evaluations_and_evidence: Sequence[tuple[CheckEvaluation, EvidenceRecord]],
    generated_at_utc: datetime | None = None,
    duration_ms: float | None = None,
    unsupported_capabilities: Sequence[str] = (),
    positive_controls: Sequence[PositiveControlReportEntry] = (),
    resource_config_observation: ResourceConfigObservation | None = None,
    resource_enforcement: ResourceEnforcementSummary | None = None,
    cleanup_outcome: CleanupReportSummary | None = None,
    claim_limitations: Sequence[str] = (),
) -> ConformanceReport:
    """Assemble a normalized ConformanceReport from evaluations and their evidence bundles."""
    reconciled = reconcile_contract_evaluations(
        contract=contract,
        run_id=run_id,
        evaluations_and_evidence=evaluations_and_evidence,
        provenance=provenance,
    )
    evaluations = [item[0] for item in reconciled]
    agg = aggregate_evaluations(evaluations)

    entries = tuple(
        CheckReportEntry(
            check_id=evaluation.check_id,
            severity=evaluation.severity,
            expected_behavior=evidence.expected_behavior,
            claimed_config=evidence.claimed_config,
            workload_observation=evidence.workload_observation,
            host_observations=evidence.host_observations,
            evidence_complete=evaluation.evidence_complete,
            contradictions=evaluation.contradictions,
            verdict=evaluation.verdict,
            reason=evaluation.reason,
            residual_risk=evaluation.residual_risk,
        )
        for evaluation, evidence in reconciled
    )

    contract_sha256 = hashlib.sha256(contract_raw_text.encode("utf-8")).hexdigest()

    return ConformanceReport(
        run_id=run_id,
        generated_at_utc=generated_at_utc or datetime.now(UTC),
        duration_ms=duration_ms,
        contract=ContractReference(
            schema_version=contract.schema_version,
            contract_id=contract.contract_id,
            profile=contract.runtime_target.profile.value,
            contract_sha256=contract_sha256,
        ),
        provenance=provenance,
        overall_verdict=agg.overall_verdict,
        exit_code=agg.exit_code,
        reason=agg.reason,
        summary=agg.summary,
        optional_non_passing=agg.optional_non_passing,
        unsupported_capabilities=tuple(unsupported_capabilities),
        positive_controls=tuple(positive_controls),
        resource_config_observation=resource_config_observation,
        resource_enforcement=resource_enforcement,
        cleanup_outcome=cleanup_outcome,
        claim_limitations=tuple(claim_limitations),
        checks=entries,
    )


def to_canonical_json(report: ConformanceReport) -> str:
    """Serialize a ConformanceReport to deterministic, key-sorted JSON."""
    payload = report.model_dump(mode="json")
    return json.dumps(payload, sort_keys=True, indent=2) + "\n"
