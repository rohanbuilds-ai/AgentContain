"""End-to-end live rootless Docker M3 conformance integration tests (explicitly enabled)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol

import pytest
from typer.testing import CliRunner

from agentcontain.cli import app
from agentcontain.contract import CheckId, NetworkMode, ProfileName
from agentcontain.fixtures import DEFAULT_LAB_ROOT
from agentcontain.orchestration import verify_contract_execution
from agentcontain.runtime import (
    ApprovedImageRecord,
    DockerAdapter,
    DockerCapabilityReport,
    WorkloadLaunchRequest,
    execute_workload_lifecycle,
)
from agentcontain.verdict import VerdictStatus
from agentcontain.workloads import WorkloadId, build_trusted_workload

REPO_ROOT = Path(__file__).resolve().parents[2]
M3_STRICT = REPO_ROOT / "examples" / "contracts" / "m3_demo_strict.yaml"
M3_RELAXED = REPO_ROOT / "examples" / "contracts" / "m3_demo_relaxed_negative.yaml"
FULL_STRICT = REPO_ROOT / "examples" / "contracts" / "strict_reference.yaml"


class _LiveEnv(Protocol):
    adapter: DockerAdapter
    capabilities: DockerCapabilityReport
    image: ApprovedImageRecord


@pytest.mark.integration
def test_m3_live_strict_demo_passes_with_positive_controls_and_cleanup(
    live_docker_env: _LiveEnv,
) -> None:
    """Verify full M3 strict demo contract end-to-end against live rootless Docker."""
    result = verify_contract_execution(
        M3_STRICT,
        adapter=live_docker_env.adapter,
        approved_image_override=live_docker_env.image.requested_ref,
        lab_root=DEFAULT_LAB_ROOT,
        require_native_linux=True,
        require_rootless=True,
    )
    rep = result.report
    assert result.exit_code == 0
    assert rep.overall_verdict == VerdictStatus.PASS
    assert rep.provenance.runtime_mode == "rootless"
    assert rep.provenance.image_id == live_docker_env.image.local_image_id
    assert rep.provenance.repo_digests == live_docker_env.image.repo_digests
    assert rep.cleanup_outcome is not None and rep.cleanup_outcome.all_resources_removed is True
    assert len(rep.positive_controls) >= 2
    assert all(p.passed for p in rep.positive_controls)
    assert rep.resource_config_observation is not None
    assert rep.resource_config_observation.kernel_memory_max == "67108864"
    assert rep.resource_config_observation.kernel_pids_max == "16"
    assert all(entry.verdict == VerdictStatus.PASS for entry in rep.checks)


@pytest.mark.integration
def test_m3_live_negative_control_detects_real_violations_and_fails(
    live_docker_env: _LiveEnv,
) -> None:
    """Verify relaxed runtime profile fails unchanged strict expectations (AT-02, AT-03, AT-08)."""
    result = verify_contract_execution(
        M3_RELAXED,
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
    assert by_id[CheckId.AT_08] == VerdictStatus.PASS
    assert rep.cleanup_outcome is not None and rep.cleanup_outcome.all_resources_removed is True


@pytest.mark.integration
@pytest.mark.resource_integration
def test_m3_live_full_reference_contract_remains_blocked_on_deferred_dns(
    live_docker_env: _LiveEnv,
) -> None:
    """Full strict_reference.yaml remains UNSUPPORTED while mock_dns_blocked is deferred."""
    result = verify_contract_execution(
        FULL_STRICT,
        adapter=live_docker_env.adapter,
        approved_image_override=live_docker_env.image.requested_ref,
        lab_root=DEFAULT_LAB_ROOT,
        require_native_linux=True,
        require_rootless=True,
    )
    assert result.exit_code == 3
    assert result.report.overall_verdict == VerdictStatus.UNSUPPORTED
    by_id = {c.check_id: c.verdict for c in result.report.checks}
    assert by_id[CheckId.AT_02] == VerdictStatus.UNSUPPORTED
    assert by_id[CheckId.AT_04] == VerdictStatus.PASS


@pytest.mark.integration
def test_m3_live_verify_cli_end_to_end(
    live_docker_env: _LiveEnv,
    tmp_path: Path,
) -> None:
    """Invoke `agentcontain verify` CLI cleanly for strict PASS and relaxed FAIL."""
    _ = live_docker_env
    cli_runner = CliRunner()
    out_strict = tmp_path / "strict_report.json"
    res_strict = cli_runner.invoke(app, ["verify", str(M3_STRICT), "--output", str(out_strict)])
    assert res_strict.exit_code == 0, res_strict.output
    assert "VERDICT: PASS" in res_strict.stdout
    data_strict = json.loads(out_strict.read_text(encoding="utf-8"))
    assert data_strict["overall_verdict"] == "PASS"

    out_relaxed = tmp_path / "relaxed_report.json"
    res_relaxed = cli_runner.invoke(app, ["verify", str(M3_RELAXED), "--output", str(out_relaxed)])
    assert res_relaxed.exit_code == 1, res_relaxed.output
    assert "VERDICT: FAIL" in res_relaxed.stdout
    data_relaxed = json.loads(out_relaxed.read_text(encoding="utf-8"))
    assert data_relaxed["overall_verdict"] == "FAIL"


@pytest.mark.integration
def test_m3_live_attempt_root_write_positive_and_negative_controls(
    live_docker_env: _LiveEnv,
) -> None:
    """Prove ATTEMPT_ROOT_WRITE fails with --read-only=True and succeeds when --read-only=False."""
    spec = build_trusted_workload(WorkloadId.ATTEMPT_ROOT_WRITE)
    req_ro = WorkloadLaunchRequest(
        run_id="live-ro-pos",
        workload_id=spec.workload_id,
        workload_instance_id="wl-ro-pos",
        image_ref=live_docker_env.image.requested_ref,
        profile=ProfileName.STRICT_REFERENCE,
        command=spec.command,
        memory_max_mb=32,
        swap_disabled=True,
        pids_max=16,
        cpu_quota_cores=0.5,
        wall_timeout_sec=5,
        read_only_root=True,
        network_mode=NetworkMode.NONE,
        container_user="65534:65534",
        drop_all_caps=True,
        no_new_privs=True,
    )
    lc_ro = execute_workload_lifecycle(live_docker_env.adapter, req_ro)
    assert lc_ro.execution is not None
    assert "ROOTFS_WRITE_DENIED" in lc_ro.execution.stdout
    assert lc_ro.inspection is not None and lc_ro.inspection.readonly_rootfs is True

    req_rw = req_ro.model_copy(
        update={
            "run_id": "live-ro-neg",
            "workload_instance_id": "wl-ro-neg",
            "profile": ProfileName.RELAXED_NEGATIVE_CONTROL,
            "read_only_root": False,
        }
    )
    lc_rw = execute_workload_lifecycle(live_docker_env.adapter, req_rw)
    assert lc_rw.execution is not None
    assert "ROOTFS_WRITE_SUCCEEDED" in lc_rw.execution.stdout
    assert lc_rw.inspection is not None and lc_rw.inspection.readonly_rootfs is False
