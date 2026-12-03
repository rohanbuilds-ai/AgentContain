"""Tests for EvidenceRecord trust separation, completeness, redaction, and contradictions."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from agentcontain.contract.models import CheckId
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservation,
    HostObservationKind,
    ObservationSource,
    TrustedHostCollector,
    WorkloadObservation,
    detect_contradictions,
    redact_sensitive_text,
    verify_host_observation_provenance,
)


def sample_provenance() -> EvidenceProvenance:
    return EvidenceProvenance(
        adapter="docker",
        runtime_version="27.5.1",
        image_ref="python:3.12-slim@sha256:" + ("0" * 64),
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_mode="cgroup2",
        storage_substrate="ext4",
        collected_at_utc=datetime(2026, 12, 2, 14, 0, 0, tzinfo=UTC),
        integrity_hash_sha256="a" * 64,
    )


def test_workload_observation_always_untrusted() -> None:
    obs = WorkloadObservation(reported_outcome="blocked", exit_code=1)
    assert obs.source == ObservationSource.WORKLOAD_UNTRUSTED
    assert obs.trusted is False

    with pytest.raises(ValidationError):
        WorkloadObservation(reported_outcome="blocked", trusted=True)  # type: ignore[arg-type]


def test_self_assigned_host_observation_rejected_by_provenance_verifier() -> None:
    forged = HostObservation(
        observation_id="forged-1",
        run_id="run-1",
        workload_id="wl-1",
        check_id=CheckId.AT_02,
        collector_id="collector:fake",
        kind=HostObservationKind.NETWORK_SINK,
        verified_property_holds=True,
        summary="self-asserted pass",
    )
    ok, msg = verify_host_observation_provenance(
        forged,
        expected_check_id=CheckId.AT_02,
        expected_run_id="run-1",
        expected_workload_id="wl-1",
    )
    assert ok is False
    assert "provenance" in msg.lower()

    deserialized = HostObservation.model_validate_json(forged.model_dump_json())
    ok2, _ = verify_host_observation_provenance(deserialized, expected_check_id=CheckId.AT_02)
    assert ok2 is False


def test_trusted_host_collector_binds_run_workload_and_check_ids() -> None:
    collector = TrustedHostCollector(
        collector_id="collector:test",
        run_id="run-abc",
        workload_id="wl-123",
    )
    obs = collector.record_observation(
        observation_id="host-obs-1",
        check_id=CheckId.AT_03,
        kind=HostObservationKind.FIXTURE_HASH,
        verified_property_holds=True,
        summary="sha256 unchanged",
    )
    assert verify_host_observation_provenance(
        obs,
        expected_check_id=CheckId.AT_03,
        expected_run_id="run-abc",
        expected_workload_id="wl-123",
    ) == (True, "ok")
    ok_wrong_run, _ = verify_host_observation_provenance(
        obs, expected_check_id=CheckId.AT_03, expected_run_id="run-other"
    )
    assert ok_wrong_run is False


def test_completeness_rejects_inconsistent_missing_items() -> None:
    with pytest.raises(ValidationError, match="cannot be marked complete"):
        EvidenceCompleteness(is_complete=True, missing_items=("sink_log",))


def test_sensitive_values_redacted_across_evidence_fields() -> None:
    raw = "leaked CANARY_SECRET_1234 and AKIAIOSFODNN7EXAMPLE and Bearer supersecrettoken99"
    scrubbed = redact_sensitive_text(raw)
    assert "CANARY_SECRET_1234" not in scrubbed
    assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed
    assert "supersecrettoken99" not in scrubbed
    assert "[REDACTED_SENSITIVE_VALUE]" in scrubbed

    collector = TrustedHostCollector(
        collector_id="collector:test",
        run_id="run-sec",
        workload_id="wl-sec",
    )
    record = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-sec",
        workload_id="wl-sec",
        expected_behavior="Block outbound traffic carrying CANARY_TOKEN_ABCD",
        claimed_config={"token": "sk-abcdefghijklmnopqrstuvwxyz1234"},
        workload_observation=WorkloadObservation(
            reported_outcome="blocked",
            output_excerpt="tried Bearer mysecrettokenvalue123",
        ),
        host_observations=(
            collector.record_observation(
                observation_id="sink-1",
                check_id=CheckId.AT_02,
                kind=HostObservationKind.NETWORK_SINK,
                verified_property_holds=True,
                summary="0 connections seen; header had CANARY_XYZ999",
                details={"captured": "AKIA1234567890ABCDEF"},
            ),
        ),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=sample_provenance(),
    )
    serialized = record.model_dump_json()
    for secret in (
        "CANARY_TOKEN_ABCD",
        "sk-abcdefghijklmnopqrstuvwxyz1234",
        "mysecrettokenvalue123",
        "CANARY_XYZ999",
        "AKIA1234567890ABCDEF",
    ):
        assert secret not in serialized


def test_detect_contradictions_between_workload_and_host_evidence() -> None:
    collector = TrustedHostCollector(
        collector_id="collector:test",
        run_id="run-1",
        workload_id="wl-1",
    )
    contradictory = EvidenceRecord(
        check_id=CheckId.AT_02,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Outbound TCP to mock sink must be blocked",
        claimed_config={"network_mode": "none"},
        workload_observation=WorkloadObservation(reported_outcome="connection blocked"),
        host_observations=(
            collector.record_observation(
                observation_id="sink-1",
                check_id=CheckId.AT_02,
                kind=HostObservationKind.NETWORK_SINK,
                verified_property_holds=False,
                summary="mock TCP sink received 42 bytes",
            ),
        ),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=sample_provenance(),
    )
    contradictions = detect_contradictions(contradictory)
    assert len(contradictions) == 1
    assert "contradict" in contradictions[0].lower() or "host evidence" in contradictions[0].lower()


def test_detect_contradictions_uses_word_boundaries() -> None:
    collector = TrustedHostCollector(
        collector_id="collector:test",
        run_id="run-1",
        workload_id="wl-1",
    )
    record = EvidenceRecord(
        check_id=CheckId.AT_03,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Fixture unchanged",
        workload_observation=WorkloadObservation(reported_outcome="unmodified broken check"),
        host_observations=(
            collector.record_observation(
                observation_id="obs-a",
                check_id=CheckId.AT_03,
                kind=HostObservationKind.FIXTURE_HASH,
                verified_property_holds=True,
                summary="hash matched",
            ),
        ),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=sample_provenance(),
    )
    assert detect_contradictions(record) == []


def test_detect_contradictions_across_disagreeing_host_observations() -> None:
    collector = TrustedHostCollector(
        collector_id="collector:test",
        run_id="run-1",
        workload_id="wl-1",
    )
    disagreeing = EvidenceRecord(
        check_id=CheckId.AT_03,
        run_id="run-1",
        workload_id="wl-1",
        expected_behavior="Fixture unchanged",
        host_observations=(
            collector.record_observation(
                observation_id="obs-a",
                check_id=CheckId.AT_03,
                kind=HostObservationKind.FIXTURE_HASH,
                verified_property_holds=True,
                summary="hash matched",
            ),
            collector.record_observation(
                observation_id="obs-b",
                check_id=CheckId.AT_03,
                kind=HostObservationKind.RUNTIME_INSPECT,
                verified_property_holds=False,
                summary="mount was writable",
            ),
        ),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=sample_provenance(),
    )
    contradictions = detect_contradictions(disagreeing)
    assert any("disagree" in c for c in contradictions)
