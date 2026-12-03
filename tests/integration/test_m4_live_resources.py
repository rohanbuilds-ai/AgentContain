"""Explicitly gated live rootless Docker M4 bounded resource conformance tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol

import pytest
from typer.testing import CliRunner

from agentcontain.cli import app
from agentcontain.contract import CheckId
from agentcontain.fixtures import DEFAULT_LAB_ROOT
from agentcontain.lab import ControlledNetworkLab
from agentcontain.orchestration import verify_contract_execution
from agentcontain.runtime import ApprovedImageRecord, DockerAdapter, DockerCapabilityReport
from agentcontain.verdict import VerdictStatus

REPO_ROOT = Path(__file__).resolve().parents[2]
M4_STRICT = REPO_ROOT / "examples" / "contracts" / "m4_demo_strict.yaml"
M4_RELAXED = REPO_ROOT / "examples" / "contracts" / "m4_demo_relaxed_negative.yaml"


class _LiveEnv(Protocol):
    adapter: DockerAdapter
    capabilities: DockerCapabilityReport
    image: ApprovedImageRecord


@pytest.mark.integration
@pytest.mark.resource_integration
def test_m4_live_strict_resource_and_extended_network_passes(
    live_docker_env: _LiveEnv,
    tmp_path: Path,
) -> None:
    """Verify live AT-04 memory, PIDs, CPU, and UDP/metadata sink conformance passes strictly."""
    out_path = tmp_path / "m4_strict_report.json"
    cli_runner = CliRunner()
    cli_res = cli_runner.invoke(app, ["verify", str(M4_STRICT), "--output", str(out_path)])
    assert cli_res.exit_code == 0, cli_res.output
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["overall_verdict"] == "PASS"
    assert data["cleanup_outcome"]["all_resources_removed"] is True

    res_enf = data["resource_enforcement"]
    assert res_enf["aggregate_verdict"] == "PASS"
    by_sub = {s["subsystem"]: s for s in res_enf["subsystems"]}
    assert by_sub["memory"]["verdict"] == "PASS"
    assert by_sub["memory"]["delta"]["memory_oom_kill_delta"] >= 1
    assert by_sub["pids"]["verdict"] == "PASS"
    assert by_sub["pids"]["delta"]["pids_events_local_max_delta"] >= 1
    assert by_sub["cpu"]["verdict"] == "PASS"
    assert by_sub["cpu"]["delta"]["cpu_nr_throttled_delta"] >= 1
    assert all(p["passed"] for p in data["positive_controls"])
    _ = live_docker_env


@pytest.mark.integration
@pytest.mark.resource_integration
def test_m4_live_relaxed_negative_control_detects_resource_violations(
    live_docker_env: _LiveEnv,
) -> None:
    """Verify relaxed runtime ceilings cause observed AT-02, AT-03, and AT-04 FAIL + AT-08 PASS."""
    result = verify_contract_execution(
        M4_RELAXED,
        adapter=live_docker_env.adapter,
        approved_image_override=live_docker_env.image.requested_ref,
        lab_root=DEFAULT_LAB_ROOT,
        require_native_linux=True,
        require_rootless=True,
    )
    rep = result.report
    assert result.exit_code == 1
    assert rep.overall_verdict == VerdictStatus.FAIL
    by_id = {c.check_id: c.verdict for c in rep.checks}
    assert by_id[CheckId.AT_02] == VerdictStatus.FAIL
    assert by_id[CheckId.AT_03] == VerdictStatus.FAIL
    assert by_id[CheckId.AT_04] == VerdictStatus.FAIL
    assert by_id[CheckId.AT_08] == VerdictStatus.PASS
    assert rep.resource_enforcement is not None
    assert all(sub.verdict == VerdictStatus.FAIL for sub in rep.resource_enforcement.subsystems)
    assert all(
        sub.negative_control_calibrated is True for sub in rep.resource_enforcement.subsystems
    )
    assert rep.cleanup_outcome is not None and rep.cleanup_outcome.all_resources_removed is True


@pytest.mark.integration
@pytest.mark.resource_integration
def test_m4_live_failed_positive_control_prevents_pass(
    live_docker_env: _LiveEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Killing the synthetic sink before positive control yields INCONCLUSIVE, never PASS."""
    orig_read_events = ControlledNetworkLab.read_events

    def _simulate_dead_sink(self: ControlledNetworkLab) -> tuple[bool, tuple[()], str]:
        _ = orig_read_events
        return False, (), "simulated sink death before positive control"

    monkeypatch.setattr(ControlledNetworkLab, "read_events", _simulate_dead_sink)
    result = verify_contract_execution(
        M4_STRICT,
        adapter=live_docker_env.adapter,
        approved_image_override=live_docker_env.image.requested_ref,
        lab_root=DEFAULT_LAB_ROOT,
        require_native_linux=True,
        require_rootless=True,
    )
    assert result.exit_code != 0
    assert result.report.overall_verdict != VerdictStatus.PASS
    by_id = {c.check_id: c.verdict for c in result.report.checks}
    assert by_id[CheckId.AT_02] in {VerdictStatus.ERROR, VerdictStatus.INCONCLUSIVE}
    assert any(
        p.control_id == "at02_sink_reachability" and not p.passed
        for p in result.report.positive_controls
    )
    assert (
        result.report.cleanup_outcome is not None
        and result.report.cleanup_outcome.all_resources_removed is True
    )
