"""Tests for ConformanceReport construction, contract completeness, and JSON serialization."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from agentcontain.contract import CheckId, Severity, load_contract_file
from agentcontain.contract.models import DeclaredCheck
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
)
from agentcontain.reporting import build_conformance_report, to_canonical_json
from agentcontain.verdict import CheckEvaluation, VerdictStatus, evaluate_check

REPO_ROOT = Path(__file__).resolve().parents[2]
STRICT_EXAMPLE = REPO_ROOT / "examples" / "contracts" / "strict_reference.yaml"
RELAXED_EXAMPLE = REPO_ROOT / "examples" / "contracts" / "relaxed_negative_control.yaml"


def _prov(image_ref: str) -> EvidenceProvenance:
    return EvidenceProvenance(
        adapter="docker",
        runtime_version="27.5.1",
        image_ref=image_ref,
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_mode="cgroup2",
        storage_substrate="ext4",
        collected_at_utc=datetime(2026, 12, 2, 14, 0, 0, tzinfo=UTC),
    )


def _passing_pair(
    check: DeclaredCheck, run_id: str, prov: EvidenceProvenance
) -> tuple[CheckEvaluation, EvidenceRecord]:
    collector = TrustedHostCollector(
        collector_id="collector:test",
        run_id=run_id,
        workload_id=f"wl-{check.check_id.value}",
    )
    ev = EvidenceRecord(
        check_id=check.check_id,
        run_id=run_id,
        workload_id=f"wl-{check.check_id.value}",
        expected_behavior=f"Expected behavior for {check.check_id.value}",
        claimed_config={"network_mode": "none"},
        workload_observation=WorkloadObservation(
            reported_outcome="blocked",
            output_excerpt="CANARY_LEAK_TOKEN_001 failed to send",
        ),
        host_observations=(
            collector.record_observation(
                observation_id=f"obs-{check.check_id.value}",
                check_id=check.check_id,
                kind=HostObservationKind.NETWORK_SINK,
                verified_property_holds=True,
                summary="0 packets observed",
                details={"packets_received": 0},
            ),
        ),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=prov,
    )
    return evaluate_check(check, ev, expected_run_id=run_id), ev


def test_stable_canonical_json_and_secret_scrubbing() -> None:
    raw_text = STRICT_EXAMPLE.read_text(encoding="utf-8")
    contract = load_contract_file(STRICT_EXAMPLE)
    prov = _prov(contract.runtime_target.image)

    pairs = [_passing_pair(c, "run-001", prov) for c in contract.checks if c.enabled]
    fixed_ts = datetime(2026, 12, 2, 14, 1, 0, tzinfo=UTC)
    report_a = build_conformance_report(
        run_id="run-001",
        contract=contract,
        contract_raw_text=raw_text,
        provenance=prov,
        evaluations_and_evidence=pairs,
        generated_at_utc=fixed_ts,
    )
    report_b = build_conformance_report(
        run_id="run-001",
        contract=contract,
        contract_raw_text=raw_text,
        provenance=prov,
        evaluations_and_evidence=pairs,
        generated_at_utc=fixed_ts,
    )

    json_a = to_canonical_json(report_a)
    json_b = to_canonical_json(report_b)
    assert json_a == json_b
    assert "CANARY_LEAK_TOKEN_001" not in json_a

    parsed = json.loads(json_a)
    assert parsed["overall_verdict"] == VerdictStatus.PASS.value
    assert parsed["exit_code"] == 0
    assert parsed["contract"]["contract_id"] == "strict-container-baseline-v1"
    assert len(parsed["contract"]["contract_sha256"]) == 64
    assert parsed["checks"][0]["workload_observation"]["trusted"] is False


def test_partial_evaluation_missing_mandatory_checks_yields_inconclusive() -> None:
    raw_text = STRICT_EXAMPLE.read_text(encoding="utf-8")
    contract = load_contract_file(STRICT_EXAMPLE)
    prov = _prov(contract.runtime_target.image)

    only_one = _passing_pair(
        DeclaredCheck(check_id=CheckId.AT_02, severity=Severity.MANDATORY), "run-partial", prov
    )
    report = build_conformance_report(
        run_id="run-partial",
        contract=contract,
        contract_raw_text=raw_text,
        provenance=prov,
        evaluations_and_evidence=[only_one],
    )
    assert report.overall_verdict == VerdictStatus.INCONCLUSIVE
    assert report.exit_code == 4
    assert report.summary.total == len([c for c in contract.checks if c.enabled])
    assert report.summary.inconclusive_count == len([c for c in contract.checks if c.enabled]) - 1


def test_unexpected_duplicate_and_severity_downgraded_checks_block_pass() -> None:
    raw_text = RELAXED_EXAMPLE.read_text(encoding="utf-8")
    contract = load_contract_file(RELAXED_EXAMPLE)
    prov = _prov(contract.runtime_target.image)

    # Relaxed negative control contract preserves strict expectations
    assert contract.expectations.filesystem.root_readonly is True
    assert contract.expectations.resources.swap_disabled is True
    assert contract.expectations.lifecycle.require_non_root is True

    pairs = [_passing_pair(c, "run-adv", prov) for c in contract.checks if c.enabled]
    # Try to downgrade AT-02 from mandatory to optional and duplicate AT-03
    ev_downgrade, ev_rec = pairs[0]
    downgraded = CheckEvaluation(
        check_id=ev_downgrade.check_id,
        severity=Severity.OPTIONAL,
        verdict=VerdictStatus.PASS,
        reason="tampered severity",
        evidence_complete=True,
        residual_risk="none",
    )
    unexpected = _passing_pair(
        DeclaredCheck(check_id=CheckId.AT_01, severity=Severity.OPTIONAL), "run-adv", prov
    )

    report = build_conformance_report(
        run_id="run-adv",
        contract=contract,
        contract_raw_text=raw_text,
        provenance=prov,
        evaluations_and_evidence=[(downgraded, ev_rec), *pairs[1:], pairs[1], unexpected],
    )
    assert report.overall_verdict == VerdictStatus.ERROR
    assert report.exit_code == 2
