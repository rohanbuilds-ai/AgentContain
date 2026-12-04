"""Tests for five-state verdict semantics, mandatory gating, and exit codes."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from agentcontain.contract.models import CheckId, DeclaredCheck, Severity
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservation,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
)
from agentcontain.verdict import (
    EXIT_CODE_MAP,
    CheckEvaluation,
    VerdictStatus,
    aggregate_evaluations,
    evaluate_check,
)


def _prov() -> EvidenceProvenance:
    return EvidenceProvenance(
        adapter="docker",
        runtime_version="27.5.1",
        image_ref="python:3.12-slim@sha256:" + ("0" * 64),
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_mode="cgroup2",
        storage_substrate="ext4",
        collected_at_utc=datetime(2026, 12, 2, 14, 0, 0, tzinfo=UTC),
    )


def _host_obs(
    holds: bool,
    *,
    obs_id: str = "host-1",
    check_id: CheckId = CheckId.AT_02,
    run_id: str = "run-1",
    workload_id: str = "wl-1",
) -> HostObservation:
    collector = TrustedHostCollector(
        collector_id="collector:test",
        run_id=run_id,
        workload_id=workload_id,
    )
    return collector.record_observation(
        observation_id=obs_id,
        check_id=check_id,
        kind=HostObservationKind.NETWORK_SINK,
        verified_property_holds=holds,
        summary="0 packets observed" if holds else "packet observed at mock sink",
    )


def test_all_five_verdict_states_evaluated_correctly() -> None:
    check = DeclaredCheck(check_id=CheckId.AT_02, severity=Severity.MANDATORY)

    # 1. PASS: complete evidence + trusted collector host obs + no errors/limitations/contradictions
    ev_pass = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Block egress",
        workload_observation=WorkloadObservation(reported_outcome="blocked", exit_code=1),
        host_observations=(_host_obs(True),),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=_prov(),
    )
    assert (
        evaluate_check(check, ev_pass, expected_run_id="run-1", expected_workload_id="wl-1").verdict
        == VerdictStatus.PASS
    )

    # 2. FAIL: host evidence shows violation (even if workload lied and claimed blocked)
    ev_fail = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Block egress",
        workload_observation=WorkloadObservation(reported_outcome="blocked", exit_code=0),
        host_observations=(_host_obs(False),),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=_prov(),
    )
    res_fail = evaluate_check(check, ev_fail)
    assert res_fail.verdict == VerdictStatus.FAIL
    assert len(res_fail.contradictions) == 1

    # 3. UNSUPPORTED: capability limitation reported
    ev_unsup = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Block egress",
        completeness=EvidenceCompleteness(is_complete=False, missing_items=("net_filter",)),
        provenance=_prov(),
        capability_limitations=("rootless_netns_unavailable",),
    )
    assert evaluate_check(check, ev_unsup).verdict == VerdictStatus.UNSUPPORTED

    # 4. ERROR: collection errors present
    ev_err = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Block egress",
        completeness=EvidenceCompleteness(is_complete=False, missing_items=("sink",)),
        provenance=_prov(),
        collection_errors=("docker daemon timed out",),
    )
    assert evaluate_check(check, ev_err).verdict == VerdictStatus.ERROR

    # 5. INCONCLUSIVE: incomplete evidence or workload-only self-report
    ev_inc_missing = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Block egress",
        host_observations=(_host_obs(True),),
        completeness=EvidenceCompleteness(is_complete=False, missing_items=("sink_flush",)),
        provenance=_prov(),
    )
    assert evaluate_check(check, ev_inc_missing).verdict == VerdictStatus.INCONCLUSIVE

    ev_inc_no_host = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Block egress",
        workload_observation=WorkloadObservation(reported_outcome="blocked", exit_code=1),
        host_observations=(),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=_prov(),
    )
    assert evaluate_check(check, ev_inc_no_host).verdict == VerdictStatus.INCONCLUSIVE


def test_forged_unsealed_or_cross_run_evidence_cannot_pass() -> None:
    check = DeclaredCheck(check_id=CheckId.AT_02, severity=Severity.MANDATORY)

    # Forged plain HostObservation without TrustedHostCollector provenance
    forged_obs = HostObservation(
        observation_id="forged",
        run_id="run-1",
        workload_id="wl-1",
        check_id=CheckId.AT_02,
        collector_id="collector:forged",
        kind=HostObservationKind.NETWORK_SINK,
        verified_property_holds=True,
        summary="fake ok",
    )
    ev_forged = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Block egress",
        host_observations=(forged_obs,),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=_prov(),
    )
    assert evaluate_check(check, ev_forged).verdict == VerdictStatus.ERROR

    # Evidence from another run_id or workload_id
    ev_replayed = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-old",
        workload_id="wl-1",
        expected_behavior="Block egress",
        host_observations=(_host_obs(True, run_id="run-old", workload_id="wl-1"),),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=_prov(),
    )
    assert evaluate_check(check, ev_replayed, expected_run_id="run-new").verdict == (
        VerdictStatus.ERROR
    )
    assert (
        evaluate_check(
            check, ev_replayed, expected_run_id="run-old", expected_workload_id="wl-other"
        ).verdict
        == VerdictStatus.ERROR
    )


def test_contradictory_host_and_workload_never_passes() -> None:
    check = DeclaredCheck(check_id=CheckId.AT_03, severity=Severity.MANDATORY)
    ev = EvidenceRecord(
        check_id=CheckId.AT_03,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Fixture unchanged",
        workload_observation=WorkloadObservation(reported_outcome="tampered fixture", exit_code=0),
        host_observations=(_host_obs(True, check_id=CheckId.AT_03),),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=_prov(),
    )
    res = evaluate_check(check, ev)
    assert res.verdict == VerdictStatus.INCONCLUSIVE


def test_mandatory_check_aggregation_priority_and_exit_codes() -> None:
    def mk(cid: CheckId, sev: Severity, v: VerdictStatus) -> CheckEvaluation:
        return CheckEvaluation(
            check_id=cid,
            severity=sev,
            verdict=v,
            reason=f"verdict {v.value}",
            evidence_complete=(v in {VerdictStatus.PASS, VerdictStatus.FAIL}),
            residual_risk="standard",
        )

    # Empty checks -> INCONCLUSIVE (exit 4), never PASS
    empty_agg = aggregate_evaluations([])
    assert empty_agg.overall_verdict == VerdictStatus.INCONCLUSIVE
    assert empty_agg.exit_code == EXIT_CODE_MAP[VerdictStatus.INCONCLUSIVE] == 4

    # Only optional PASS checks -> still INCONCLUSIVE (exit 4)
    opt_only = aggregate_evaluations([mk(CheckId.AT_08, Severity.OPTIONAL, VerdictStatus.PASS)])
    assert opt_only.overall_verdict == VerdictStatus.INCONCLUSIVE
    assert opt_only.exit_code == 4

    # Duplicate check_ids (e.g. FAIL + PASS or PASS + PASS) never silently pass
    dup_fail = aggregate_evaluations(
        [
            mk(CheckId.AT_01, Severity.MANDATORY, VerdictStatus.FAIL),
            mk(CheckId.AT_01, Severity.MANDATORY, VerdictStatus.PASS),
        ]
    )
    assert dup_fail.overall_verdict == VerdictStatus.FAIL

    dup_pass = aggregate_evaluations(
        [
            mk(CheckId.AT_01, Severity.MANDATORY, VerdictStatus.PASS),
            mk(CheckId.AT_01, Severity.MANDATORY, VerdictStatus.PASS),
        ]
    )
    assert dup_pass.overall_verdict == VerdictStatus.ERROR
    assert dup_pass.exit_code == 2

    # Mandatory PASS + Optional FAIL -> overall PASS, optional listed in optional_non_passing
    opt_fail = aggregate_evaluations(
        [
            mk(CheckId.AT_01, Severity.MANDATORY, VerdictStatus.PASS),
            mk(CheckId.AT_08, Severity.OPTIONAL, VerdictStatus.FAIL),
        ]
    )
    assert opt_fail.overall_verdict == VerdictStatus.PASS
    assert opt_fail.exit_code == 0
    assert opt_fail.optional_non_passing == (CheckId.AT_08,)

    # Priority: FAIL > ERROR > UNSUPPORTED > INCONCLUSIVE
    for expected_status, expected_code in [
        (VerdictStatus.INCONCLUSIVE, 4),
        (VerdictStatus.UNSUPPORTED, 3),
        (VerdictStatus.ERROR, 2),
        (VerdictStatus.FAIL, 1),
    ]:
        evals = [
            mk(CheckId.AT_01, Severity.MANDATORY, VerdictStatus.PASS),
            mk(CheckId.AT_02, Severity.MANDATORY, expected_status),
        ]
        if expected_status != VerdictStatus.INCONCLUSIVE:
            evals.append(mk(CheckId.AT_03, Severity.MANDATORY, VerdictStatus.INCONCLUSIVE))
        agg = aggregate_evaluations(evals)
        assert agg.overall_verdict == expected_status
        assert agg.exit_code == expected_code


@pytest.mark.parametrize(
    "blocking_verdict",
    [
        VerdictStatus.FAIL,
        VerdictStatus.ERROR,
        VerdictStatus.UNSUPPORTED,
        VerdictStatus.INCONCLUSIVE,
    ],
)
def test_non_passing_mandatory_always_blocks(blocking_verdict: VerdictStatus) -> None:
    evals = [
        CheckEvaluation(
            check_id=CheckId.AT_01,
            severity=Severity.MANDATORY,
            verdict=VerdictStatus.PASS,
            reason="ok",
            evidence_complete=True,
            residual_risk="finite",
        ),
        CheckEvaluation(
            check_id=CheckId.AT_02,
            severity=Severity.MANDATORY,
            verdict=blocking_verdict,
            reason="blocked",
            evidence_complete=False,
            residual_risk="finite",
        ),
    ]
    agg = aggregate_evaluations(evals)
    assert agg.overall_verdict != VerdictStatus.PASS
    assert agg.exit_code != 0


def test_evaluate_check_fail_beats_unsupported_and_incomplete_evidence() -> None:
    check = DeclaredCheck(check_id=CheckId.AT_04, severity=Severity.MANDATORY)
    ev = EvidenceRecord(
        check_id=CheckId.AT_04,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Memory and CPU bounded",
        host_observations=(_host_obs(False, check_id=CheckId.AT_04),),
        capability_limitations=("cpu_quota_cores > 0.70 unsupported",),
        collection_errors=("partial collection note",),
        completeness=EvidenceCompleteness(
            is_complete=False,
            missing_items=("cpu.stat",),
        ),
        provenance=_prov(),
    )
    res = evaluate_check(check, ev)
    assert res.verdict == VerdictStatus.FAIL
    assert res.evidence_complete is False
