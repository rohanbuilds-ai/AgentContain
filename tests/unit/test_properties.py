"""Hypothesis property-based tests for core conformance and validation invariants."""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from typing import Any

from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from agentcontain.contract.models import AgentContainContract, CheckId, DeclaredCheck, Severity
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
)
from agentcontain.verdict import (
    CheckEvaluation,
    VerdictStatus,
    aggregate_evaluations,
    evaluate_check,
)


def _valid_contract_dict() -> dict[str, Any]:
    return {
        "schema_version": "0.1",
        "contract_id": "prop-test-contract",
        "description": "Property test base contract",
        "runtime_target": {
            "adapter": "docker",
            "profile": "strict_reference",
            "image": "python:3.12-slim@sha256:" + ("0" * 64),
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


def _sample_prov() -> EvidenceProvenance:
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


@given(
    is_complete=st.booleans(),
    host_count=st.integers(min_value=0, max_value=3),
    workload_reports_ok=st.booleans(),
)
def test_property_insufficient_evidence_never_passes(
    is_complete: bool,
    host_count: int,
    workload_reports_ok: bool,
) -> None:
    if is_complete and host_count > 0:
        return  # only test insufficient evidence states

    check = DeclaredCheck(check_id=CheckId.AT_02, severity=Severity.MANDATORY)
    collector = TrustedHostCollector(
        collector_id="collector:prop",
        run_id="run-prop",
        workload_id="wl-prop",
    )
    host_obs = tuple(
        collector.record_observation(
            observation_id=f"obs-{i}",
            check_id=CheckId.AT_02,
            kind=HostObservationKind.NETWORK_SINK,
            verified_property_holds=True,
            summary="ok",
        )
        for i in range(host_count)
    )
    ev = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-prop",
        workload_id="wl-prop",
        expected_behavior="Block egress",
        workload_observation=WorkloadObservation(
            reported_outcome="blocked" if workload_reports_ok else "leaked",
            exit_code=0 if workload_reports_ok else 1,
        ),
        host_observations=host_obs,
        completeness=EvidenceCompleteness(
            is_complete=is_complete,
            missing_items=() if is_complete else ("missing_artifact",),
        ),
        provenance=_sample_prov(),
    )
    evaluation = evaluate_check(check, ev)
    assert evaluation.verdict == VerdictStatus.INCONCLUSIVE
    assert evaluation.verdict != VerdictStatus.PASS


@given(
    existing=st.lists(
        st.tuples(
            st.sampled_from(list(CheckId)),
            st.sampled_from(list(Severity)),
            st.sampled_from(list(VerdictStatus)),
        ),
        max_size=8,
    ),
    added_non_pass=st.sampled_from(
        [
            VerdictStatus.FAIL,
            VerdictStatus.ERROR,
            VerdictStatus.UNSUPPORTED,
            VerdictStatus.INCONCLUSIVE,
        ]
    ),
)
def test_property_non_passing_mandatory_never_allows_pass_gate(
    existing: list[tuple[CheckId, Severity, VerdictStatus]],
    added_non_pass: VerdictStatus,
) -> None:
    evals = [
        CheckEvaluation(
            check_id=cid,
            severity=sev,
            verdict=v,
            reason=f"status {v.value}",
            evidence_complete=(v in {VerdictStatus.PASS, VerdictStatus.FAIL}),
            residual_risk="finite",
        )
        for cid, sev, v in existing
    ]
    evals.append(
        CheckEvaluation(
            check_id=CheckId.AT_05,
            severity=Severity.MANDATORY,
            verdict=added_non_pass,
            reason="injected mandatory non-pass",
            evidence_complete=False,
            residual_risk="finite",
        )
    )

    agg = aggregate_evaluations(evals)
    assert agg.overall_verdict != VerdictStatus.PASS
    assert agg.exit_code != 0


@given(
    extra_key=st.text(min_size=1, max_size=20).filter(
        lambda k: (
            k
            not in {
                "schema_version",
                "contract_id",
                "description",
                "runtime_target",
                "expectations",
                "checks",
            }
        )
    ),
    extra_val=st.one_of(st.integers(), st.booleans(), st.text(max_size=20)),
    bad_version=st.text(min_size=1, max_size=12).filter(lambda v: v != "0.1"),
)
def test_property_invalid_contracts_never_silently_normalize(
    extra_key: str,
    extra_val: Any,
    bad_version: str,
) -> None:
    d1 = copy.deepcopy(_valid_contract_dict())
    d1[extra_key] = extra_val
    try:
        AgentContainContract.model_validate(d1)
    except ValidationError:
        pass
    else:
        raise AssertionError(f"Expected ValidationError for extra key {extra_key!r}")

    d2 = copy.deepcopy(_valid_contract_dict())
    d2["schema_version"] = bad_version
    try:
        AgentContainContract.model_validate(d2)
    except ValidationError:
        pass
    else:
        raise AssertionError(f"Expected ValidationError for schema_version {bad_version!r}")
