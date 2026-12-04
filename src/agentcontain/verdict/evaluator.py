"""Five-state verdict semantics and mandatory-check aggregation gate."""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr

from agentcontain.contract.models import AgentContainContract, CheckId, DeclaredCheck, Severity
from agentcontain.evidence.models import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    detect_contradictions,
    verify_host_observation_provenance,
)


class VerdictStatus(StrEnum):
    """Strict five-state conformance verdict semantics."""

    PASS = "PASS"  # noqa: S105
    FAIL = "FAIL"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"
    INCONCLUSIVE = "INCONCLUSIVE"


EXIT_CODE_MAP: dict[VerdictStatus, int] = {
    VerdictStatus.PASS: 0,
    VerdictStatus.FAIL: 1,
    VerdictStatus.ERROR: 2,
    VerdictStatus.UNSUPPORTED: 3,
    VerdictStatus.INCONCLUSIVE: 4,
}


class _StrictVerdictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class CheckEvaluation(_StrictVerdictModel):
    """Evaluated security verdict for one declared check."""

    check_id: CheckId
    severity: Severity
    verdict: VerdictStatus
    reason: StrictStr = Field(min_length=1, max_length=512)
    evidence_complete: StrictBool
    contradictions: tuple[StrictStr, ...] = Field(default_factory=tuple)
    residual_risk: StrictStr = Field(min_length=1, max_length=512)


class VerdictSummary(_StrictVerdictModel):
    """Counts across all evaluated checks."""

    total: StrictInt = Field(ge=0)
    mandatory_total: StrictInt = Field(ge=0)
    optional_total: StrictInt = Field(ge=0)
    pass_count: StrictInt = Field(ge=0)
    fail_count: StrictInt = Field(ge=0)
    unsupported_count: StrictInt = Field(ge=0)
    error_count: StrictInt = Field(ge=0)
    inconclusive_count: StrictInt = Field(ge=0)


class AggregateVerdict(_StrictVerdictModel):
    """Deterministic overall conformance gate decision and CLI exit code."""

    overall_verdict: VerdictStatus
    exit_code: StrictInt = Field(ge=0, le=4)
    reason: StrictStr = Field(min_length=1, max_length=512)
    summary: VerdictSummary
    optional_non_passing: tuple[CheckId, ...] = Field(default_factory=tuple)


def evaluate_check(
    check: DeclaredCheck,
    evidence: EvidenceRecord,
    *,
    expected_run_id: str | None = None,
    expected_workload_id: str | None = None,
) -> CheckEvaluation:
    """Derive a five-state verdict from declared check severity and independent evidence."""
    if evidence.check_id != check.check_id:
        return CheckEvaluation(
            check_id=check.check_id,
            severity=check.severity,
            verdict=VerdictStatus.ERROR,
            reason=(
                f"evidence check_id {evidence.check_id.value!r} does not match "
                f"declared check {check.check_id.value!r}"
            ),
            evidence_complete=False,
            contradictions=(),
            residual_risk=evidence.residual_risk,
        )

    if expected_run_id is not None and evidence.run_id != expected_run_id:
        return CheckEvaluation(
            check_id=check.check_id,
            severity=check.severity,
            verdict=VerdictStatus.ERROR,
            reason=(
                f"evidence run_id {evidence.run_id!r} does not match expected run "
                f"{expected_run_id!r}"
            )[:512],
            evidence_complete=False,
            contradictions=(),
            residual_risk=evidence.residual_risk,
        )

    if expected_workload_id is not None and evidence.workload_id != expected_workload_id:
        return CheckEvaluation(
            check_id=check.check_id,
            severity=check.severity,
            verdict=VerdictStatus.ERROR,
            reason=(
                f"evidence workload_id {evidence.workload_id!r} does not match expected workload "
                f"{expected_workload_id!r}"
            )[:512],
            evidence_complete=False,
            contradictions=(),
            residual_risk=evidence.residual_risk,
        )

    if evidence.host_observations:
        if not evidence.run_id or not evidence.workload_id:
            return CheckEvaluation(
                check_id=check.check_id,
                severity=check.severity,
                verdict=VerdictStatus.ERROR,
                reason="evidence record missing run_id or workload_id binding",
                evidence_complete=False,
                contradictions=(),
                residual_risk=evidence.residual_risk,
            )

        for obs in evidence.host_observations:
            valid_origin, origin_msg = verify_host_observation_provenance(
                obs,
                expected_check_id=check.check_id,
                expected_run_id=evidence.run_id,
                expected_workload_id=evidence.workload_id,
            )
            if not valid_origin:
                return CheckEvaluation(
                    check_id=check.check_id,
                    severity=check.severity,
                    verdict=VerdictStatus.ERROR,
                    reason=f"untrusted or mismatched host observation: {origin_msg}"[:512],
                    evidence_complete=False,
                    contradictions=(),
                    residual_risk=evidence.residual_risk,
                )

    contradictions = tuple(detect_contradictions(evidence))
    if evidence.host_observations:
        all_host_hold = all(obs.verified_property_holds for obs in evidence.host_observations)
        if not all_host_hold:
            failing_summaries = "; ".join(
                obs.summary for obs in evidence.host_observations if not obs.verified_property_holds
            )
            reason = f"declared security property violated: {failing_summaries}"
            if contradictions:
                reason = f"{reason} (contradictions: {'; '.join(contradictions)})"
            return CheckEvaluation(
                check_id=check.check_id,
                severity=check.severity,
                verdict=VerdictStatus.FAIL,
                reason=reason[:512],
                evidence_complete=evidence.completeness.is_complete,
                contradictions=contradictions,
                residual_risk=evidence.residual_risk,
            )

    if evidence.collection_errors:
        joined = "; ".join(evidence.collection_errors)
        return CheckEvaluation(
            check_id=check.check_id,
            severity=check.severity,
            verdict=VerdictStatus.ERROR,
            reason=f"execution or evidence collection failed: {joined}"[:512],
            evidence_complete=evidence.completeness.is_complete,
            contradictions=(),
            residual_risk=evidence.residual_risk,
        )

    if evidence.capability_limitations:
        joined = "; ".join(evidence.capability_limitations)
        return CheckEvaluation(
            check_id=check.check_id,
            severity=check.severity,
            verdict=VerdictStatus.UNSUPPORTED,
            reason=f"runtime or environment cannot evaluate property: {joined}"[:512],
            evidence_complete=evidence.completeness.is_complete,
            contradictions=(),
            residual_risk=evidence.residual_risk,
        )

    if not evidence.completeness.is_complete:
        missing = list(evidence.completeness.missing_items) + list(
            evidence.completeness.unreadable_items
        )
        detail = ", ".join(missing) if missing else "completeness flag is false"
        return CheckEvaluation(
            check_id=check.check_id,
            severity=check.severity,
            verdict=VerdictStatus.INCONCLUSIVE,
            reason=f"incomplete evidence cannot establish conformance: {detail}"[:512],
            evidence_complete=False,
            contradictions=(),
            residual_risk=evidence.residual_risk,
        )

    if not evidence.host_observations:
        return CheckEvaluation(
            check_id=check.check_id,
            severity=check.severity,
            verdict=VerdictStatus.INCONCLUSIVE,
            reason=(
                "no independent host-side observations recorded; "
                "workload self-report alone cannot prove conformance"
            ),
            evidence_complete=False,
            contradictions=(),
            residual_risk=evidence.residual_risk,
        )

    if contradictions:
        return CheckEvaluation(
            check_id=check.check_id,
            severity=check.severity,
            verdict=VerdictStatus.INCONCLUSIVE,
            reason=f"contradictory observations prevent verification: {'; '.join(contradictions)}"[
                :512
            ],
            evidence_complete=True,
            contradictions=contradictions,
            residual_risk=evidence.residual_risk,
        )

    summaries = "; ".join(obs.summary for obs in evidence.host_observations)
    return CheckEvaluation(
        check_id=check.check_id,
        severity=check.severity,
        verdict=VerdictStatus.PASS,
        reason=f"expected behavior observed with independent host evidence: {summaries}"[:512],
        evidence_complete=True,
        contradictions=(),
        residual_risk=evidence.residual_risk,
    )


def aggregate_evaluations(evaluations: Sequence[CheckEvaluation]) -> AggregateVerdict:
    """Aggregate individual check verdicts with fail-closed mandatory gate semantics."""
    seen_ids: set[CheckId] = set()
    duplicate_ids: set[str] = set()
    for ev in evaluations:
        if ev.check_id in seen_ids:
            duplicate_ids.add(ev.check_id.value)
        seen_ids.add(ev.check_id)

    mandatory = [e for e in evaluations if e.severity == Severity.MANDATORY]
    optional = [e for e in evaluations if e.severity == Severity.OPTIONAL]

    summary = VerdictSummary(
        total=len(evaluations),
        mandatory_total=len(mandatory),
        optional_total=len(optional),
        pass_count=sum(1 for e in evaluations if e.verdict == VerdictStatus.PASS),
        fail_count=sum(1 for e in evaluations if e.verdict == VerdictStatus.FAIL),
        unsupported_count=sum(1 for e in evaluations if e.verdict == VerdictStatus.UNSUPPORTED),
        error_count=sum(1 for e in evaluations if e.verdict == VerdictStatus.ERROR),
        inconclusive_count=sum(1 for e in evaluations if e.verdict == VerdictStatus.INCONCLUSIVE),
    )

    optional_non_passing = tuple(e.check_id for e in optional if e.verdict != VerdictStatus.PASS)

    if not mandatory:
        return AggregateVerdict(
            overall_verdict=VerdictStatus.INCONCLUSIVE,
            exit_code=EXIT_CODE_MAP[VerdictStatus.INCONCLUSIVE],
            reason="no mandatory checks were evaluated; empty mandatory set cannot establish PASS",
            summary=summary,
            optional_non_passing=optional_non_passing,
        )

    # Deterministic priority order over mandatory checks: FAIL > ERROR > UNSUPPORTED > INCONCLUSIVE
    fail_blocking = [e.check_id.value for e in mandatory if e.verdict == VerdictStatus.FAIL]
    if fail_blocking:
        return AggregateVerdict(
            overall_verdict=VerdictStatus.FAIL,
            exit_code=EXIT_CODE_MAP[VerdictStatus.FAIL],
            reason=f"mandatory security check(s) failed: {', '.join(fail_blocking)}",
            summary=summary,
            optional_non_passing=optional_non_passing,
        )

    error_blocking = [e.check_id.value for e in mandatory if e.verdict == VerdictStatus.ERROR]
    if error_blocking or duplicate_ids:
        parts: list[str] = []
        if error_blocking:
            parts.append(
                f"mandatory security check(s) encountered execution/collection error: "
                f"{', '.join(error_blocking)}"
            )
        if duplicate_ids:
            parts.append(
                f"duplicate check evaluations detected: {', '.join(sorted(duplicate_ids))}"
            )
        return AggregateVerdict(
            overall_verdict=VerdictStatus.ERROR,
            exit_code=EXIT_CODE_MAP[VerdictStatus.ERROR],
            reason="; ".join(parts)[:512],
            summary=summary,
            optional_non_passing=optional_non_passing,
        )

    for status, label in (
        (VerdictStatus.UNSUPPORTED, "mandatory security check(s) unsupported by runtime/host"),
        (VerdictStatus.INCONCLUSIVE, "mandatory security check(s) yielded inconclusive evidence"),
    ):
        blocking = [e.check_id.value for e in mandatory if e.verdict == status]
        if blocking:
            return AggregateVerdict(
                overall_verdict=status,
                exit_code=EXIT_CODE_MAP[status],
                reason=f"{label}: {', '.join(blocking)}",
                summary=summary,
                optional_non_passing=optional_non_passing,
            )

    return AggregateVerdict(
        overall_verdict=VerdictStatus.PASS,
        exit_code=EXIT_CODE_MAP[VerdictStatus.PASS],
        reason=f"all {len(mandatory)} mandatory check(s) passed with sufficient host evidence",
        summary=summary,
        optional_non_passing=optional_non_passing,
    )


def reconcile_contract_evaluations(
    contract: AgentContainContract,
    run_id: str,
    evaluations_and_evidence: Sequence[tuple[CheckEvaluation, EvidenceRecord]],
    provenance: EvidenceProvenance,
) -> list[tuple[CheckEvaluation, EvidenceRecord]]:
    """Enforce contract check completeness, severity integrity, and run/evidence binding."""
    enabled_checks = {c.check_id: c for c in contract.checks if c.enabled}
    reconciled_by_id: dict[CheckId, tuple[CheckEvaluation, EvidenceRecord]] = {}
    unexpected_entries: list[tuple[CheckEvaluation, EvidenceRecord]] = []

    for evaluation, evidence in evaluations_and_evidence:
        cid = evaluation.check_id
        declared = enabled_checks.get(cid)
        if declared is None:
            unexpected_eval = CheckEvaluation(
                check_id=cid,
                severity=Severity.MANDATORY,
                verdict=VerdictStatus.ERROR,
                reason=f"unexpected check_id {cid.value!r} not enabled in contract",
                evidence_complete=False,
                contradictions=evaluation.contradictions,
                residual_risk=evaluation.residual_risk,
            )
            unexpected_entries.append((unexpected_eval, evidence))
            continue

        checked_eval = evaluate_check(declared, evidence, expected_run_id=run_id)
        if evaluation.severity != declared.severity:
            effective_eval = CheckEvaluation(
                check_id=declared.check_id,
                severity=declared.severity,
                verdict=VerdictStatus.ERROR,
                reason=(
                    f"evaluation severity {evaluation.severity.value!r} does not match "
                    f"declared contract severity {declared.severity.value!r}"
                ),
                evidence_complete=False,
                contradictions=checked_eval.contradictions,
                residual_risk=checked_eval.residual_risk,
            )
        elif evaluation.verdict == VerdictStatus.PASS or checked_eval.verdict in {
            VerdictStatus.FAIL,
            VerdictStatus.ERROR,
        }:
            effective_eval = checked_eval
        else:
            effective_eval = CheckEvaluation(
                check_id=declared.check_id,
                severity=declared.severity,
                verdict=evaluation.verdict,
                reason=evaluation.reason,
                evidence_complete=evaluation.evidence_complete,
                contradictions=evaluation.contradictions,
                residual_risk=evaluation.residual_risk,
            )

        if cid in reconciled_by_id:
            prev_eval, prev_ev = reconciled_by_id[cid]
            dup_verdict = (
                VerdictStatus.FAIL
                if VerdictStatus.FAIL in {prev_eval.verdict, effective_eval.verdict}
                else VerdictStatus.ERROR
            )
            dup_eval = CheckEvaluation(
                check_id=declared.check_id,
                severity=declared.severity,
                verdict=dup_verdict,
                reason=(
                    f"duplicate check result submitted for {cid.value!r}; "
                    "non-passing precedence enforced"
                ),
                evidence_complete=False,
                contradictions=tuple(
                    dict.fromkeys([*prev_eval.contradictions, *effective_eval.contradictions])
                ),
                residual_risk=effective_eval.residual_risk,
            )
            reconciled_by_id[cid] = (dup_eval, prev_ev)
        else:
            reconciled_by_id[cid] = (effective_eval, evidence)

    ordered: list[tuple[CheckEvaluation, EvidenceRecord]] = []
    for check in contract.checks:
        if not check.enabled:
            continue
        if check.check_id in reconciled_by_id:
            ordered.append(reconciled_by_id[check.check_id])
        else:
            missing_eval = CheckEvaluation(
                check_id=check.check_id,
                severity=check.severity,
                verdict=VerdictStatus.INCONCLUSIVE,
                reason=f"declared contract check {check.check_id.value!r} was not evaluated",
                evidence_complete=False,
                contradictions=(),
                residual_risk="Check was omitted from evaluation; property remains unverified.",
            )
            missing_evidence = EvidenceRecord(
                check_id=check.check_id,
                run_id=run_id,
                workload_id="missing-evaluation",
                expected_behavior=f"Execute and collect host evidence for {check.check_id.value}",
                completeness=EvidenceCompleteness(
                    is_complete=False,
                    missing_items=(f"{check.check_id.value}_evaluation",),
                ),
                provenance=provenance,
            )
            ordered.append((missing_eval, missing_evidence))

    ordered.extend(unexpected_entries)
    return ordered
