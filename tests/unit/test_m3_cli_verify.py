"""Unit tests for `agentcontain verify` CLI output, error handling, and exit codes."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentcontain.cli import app
from agentcontain.contract import CheckId, Severity, load_contract_file
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservationKind,
    TrustedHostCollector,
)
from agentcontain.orchestration.verifier import VerificationResult
from agentcontain.reporting import build_conformance_report, to_canonical_json
from agentcontain.verdict import VerdictStatus, evaluate_check

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parents[2]
M3_STRICT = REPO_ROOT / "examples" / "contracts" / "m3_demo_strict.yaml"


def _fake_result(verdict_status: VerdictStatus, exit_code: int) -> VerificationResult:
    raw = M3_STRICT.read_text(encoding="utf-8")
    contract = load_contract_file(M3_STRICT)
    prov = EvidenceProvenance(
        adapter="docker",
        runtime_mode="rootless",
        runtime_endpoint="unix:///run/user/1000/docker.sock",
        runtime_version="29.10.1",
        image_ref=contract.runtime_target.image,
        repo_digests=("alpine@sha256:" + ("f" * 64),),
        image_id="sha256:" + ("f" * 64),
        platform_arch="linux/amd64",
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_mode="cgroup2",
        storage_substrate="ext4",
        collected_at_utc=datetime(2026, 12, 2, 15, 0, 0, tzinfo=UTC),
    )
    collector = TrustedHostCollector(
        collector_id="collector:test", run_id="run-cli-test", workload_id="wl-cli"
    )
    pairs = []
    for i, chk in enumerate(contract.checks):
        if not chk.enabled:
            continue
        if i == 0 and verdict_status != VerdictStatus.PASS:
            if verdict_status == VerdictStatus.FAIL:
                obs = collector.record_observation(
                    observation_id=f"obs-{chk.check_id.value}",
                    check_id=chk.check_id,
                    kind=HostObservationKind.RUNTIME_INSPECT,
                    verified_property_holds=False,
                    summary="property failed",
                )
                ev = EvidenceRecord(
                    check_id=chk.check_id,
                    run_id="run-cli-test",
                    workload_id="wl-cli",
                    expected_behavior="test",
                    host_observations=(obs,),
                    completeness=EvidenceCompleteness(is_complete=True),
                    provenance=prov,
                )
            elif verdict_status == VerdictStatus.UNSUPPORTED:
                ev = EvidenceRecord(
                    check_id=chk.check_id,
                    run_id="run-cli-test",
                    workload_id="wl-cli",
                    expected_behavior="test",
                    completeness=EvidenceCompleteness(is_complete=False),
                    provenance=prov,
                    capability_limitations=("unsupported test",),
                )
            elif verdict_status == VerdictStatus.INCONCLUSIVE:
                ev = EvidenceRecord(
                    check_id=chk.check_id,
                    run_id="run-cli-test",
                    workload_id="wl-cli",
                    expected_behavior="test",
                    completeness=EvidenceCompleteness(is_complete=False),
                    provenance=prov,
                )
            else:
                ev = EvidenceRecord(
                    check_id=chk.check_id,
                    run_id="run-cli-test",
                    workload_id="wl-cli",
                    expected_behavior="test",
                    completeness=EvidenceCompleteness(is_complete=False),
                    provenance=prov,
                    collection_errors=("error test",),
                )
        else:
            obs = collector.record_observation(
                observation_id=f"obs-{chk.check_id.value}",
                check_id=chk.check_id,
                kind=HostObservationKind.RUNTIME_INSPECT,
                verified_property_holds=True,
                summary="property passed",
            )
            ev = EvidenceRecord(
                check_id=chk.check_id,
                run_id="run-cli-test",
                workload_id="wl-cli",
                expected_behavior="test",
                host_observations=(obs,),
                completeness=EvidenceCompleteness(is_complete=True),
                provenance=prov,
            )
        pairs.append((evaluate_check(chk, ev, expected_run_id="run-cli-test"), ev))

    report = build_conformance_report(
        run_id="run-cli-test",
        contract=contract,
        contract_raw_text=raw,
        provenance=prov,
        evaluations_and_evidence=pairs,
    )
    assert report.exit_code == exit_code
    _ = (CheckId, Severity)
    return VerificationResult(
        report=report, report_json=to_canonical_json(report), exit_code=exit_code
    )


@pytest.mark.parametrize(
    ("status", "expected_code"),
    [
        (VerdictStatus.PASS, 0),
        (VerdictStatus.FAIL, 1),
        (VerdictStatus.ERROR, 2),
        (VerdictStatus.UNSUPPORTED, 3),
        (VerdictStatus.INCONCLUSIVE, 4),
    ],
)
def test_verify_cli_propagates_all_five_exit_codes_and_writes_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    status: VerdictStatus,
    expected_code: int,
) -> None:
    fake = _fake_result(status, expected_code)
    monkeypatch.setattr("agentcontain.cli.verify_contract_execution", lambda *_a, **_kw: fake)
    out_file = tmp_path / f"rep_{status.value}.json"
    res = runner.invoke(app, ["verify", str(M3_STRICT), "--output", str(out_file)])
    assert res.exit_code == expected_code
    assert out_file.is_file()
    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed["overall_verdict"] == status.value

    # Running again without --force refuses overwrite with exit 2
    res_overwrite = runner.invoke(app, ["verify", str(M3_STRICT), "--output", str(out_file)])
    assert res_overwrite.exit_code == 2
    assert "without --force" in res_overwrite.output


def test_verify_cli_rejects_invalid_contract_without_running(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: '9.9'\n", encoding="utf-8")
    res = runner.invoke(app, ["verify", str(bad)])
    assert res.exit_code == 2
    assert "Traceback" not in res.output
