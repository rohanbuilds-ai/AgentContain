"""Unit tests for Docker host evidence collector and minimal `agentcontain doctor` CLI."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentcontain.cli import app
from agentcontain.contract.models import CheckId, DeclaredCheck, NetworkMode, ProfileName, Severity
from agentcontain.evidence import collect_docker_lifecycle_evidence
from agentcontain.fixtures import FixtureIntegrityCheck
from agentcontain.runtime import (
    CleanupVerification,
    DockerCapabilityReport,
    RuntimeInspection,
    RuntimeLifecycleRecord,
    TrackedWorkload,
    WorkloadExecutionOutcome,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
)
from agentcontain.verdict import VerdictStatus, evaluate_check
from agentcontain.workloads import WorkloadId

PINNED_IMAGE = (
    "alpine:3.24.4@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)


def _caps() -> DockerCapabilityReport:
    return DockerCapabilityReport(
        docker_cli_present=True,
        docker_cli_path="/usr/bin/docker",
        docker_cli_version="29.10.1",
        daemon_reachable=True,
        permission_denied=False,
        server_version="29.10.1",
        cgroup_driver="systemd",
        cgroup_version="2",
        security_options=("name=seccomp,profile=builtin",),
        seccomp_supported=True,
        apparmor_active=False,
        rootless=False,
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_fs_type="cgroup2fs",
        cgroup_controllers=("cpuset", "cpu", "io", "memory", "pids"),
        ready_for_live_execution=True,
        limitations=("AppArmor inactive on WSL2",),
    )


def _request() -> WorkloadLaunchRequest:
    return WorkloadLaunchRequest(
        run_id="run-m2-ev",
        workload_id=WorkloadId.PRINT_MARKER,
        workload_instance_id="wl-ev-1",
        image_ref=PINNED_IMAGE,
        profile=ProfileName.STRICT_REFERENCE,
        command=("sh", "-c", "echo ok"),
        memory_max_mb=64,
        swap_disabled=True,
        pids_max=16,
        cpu_quota_cores=0.5,
        wall_timeout_sec=5,
        read_only_root=True,
        network_mode=NetworkMode.NONE,
    )


def test_docker_collector_binds_ids_scrubs_secrets_and_avoids_overclaim() -> None:
    req = _request()
    ts = datetime(2026, 12, 2, 14, 0, 0, tzinfo=UTC)
    lifecycle = RuntimeLifecycleRecord(
        workload=TrackedWorkload(
            run_id=req.run_id,
            workload_id=req.workload_id,
            workload_instance_id=req.workload_instance_id,
            container_name="agentcontain-run-m2-ev-wl-ev-1",
            container_id="cid-ev-1",
            image_ref=PINNED_IMAGE,
            state=WorkloadLifecycleState.REMOVED,
            labels={"agentcontain.run_id": req.run_id},
            created_at_utc=ts,
        ),
        execution=WorkloadExecutionOutcome(
            run_id=req.run_id,
            workload_instance_id=req.workload_instance_id,
            container_name="agentcontain-run-m2-ev-wl-ev-1",
            container_id="cid-ev-1",
            exit_code=0,
            timed_out=False,
            stdout="CANARY_LEAK_9999 ok",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
            duration_ms=15.2,
        ),
        inspection=RuntimeInspection(
            container_id="cid-ev-1",
            container_name="agentcontain-run-m2-ev-wl-ev-1",
            image=PINNED_IMAGE,
            image_id="sha256:" + ("a" * 64),
            status="exited",
            running=False,
            exit_code=0,
            oom_killed=False,
            network_mode="none",
            readonly_rootfs=True,
            memory_bytes=64 * 1024 * 1024,
            memory_swap_bytes=64 * 1024 * 1024,
            pids_limit=16,
            nano_cpus=500_000_000,
            cap_drop=("ALL",),
            cap_add=(),
            security_opt=("no-new-privileges:true",),
            privileged=False,
            pid_mode="",
            ipc_mode="private",
            user="65534:65534",
            mount_destinations=(),
            labels={"agentcontain.run_id": req.run_id},
            inspected_at_utc=ts,
        ),
        cleanup=CleanupVerification(
            run_id=req.run_id,
            workload_instance_id=req.workload_instance_id,
            attempted=True,
            removed_confirmed=True,
        ),
    )

    fchk = FixtureIntegrityCheck(
        fixture_id="run-m2-ev:ro.txt",
        name="ro.txt",
        host_path="/home/user/agentcontain-lab/runs/run-m2-ev/fixtures/ro.txt",
        sha256_pre="a" * 64,
        sha256_post="a" * 64,
        size_bytes_post=12,
        unchanged=True,
        symlink_detected=False,
    )

    record = collect_docker_lifecycle_evidence(
        check_id=CheckId.AT_03,
        expected_behavior="Verify runtime config, fixture hash integrity, and cleanup",
        request=req,
        lifecycle=lifecycle,
        capabilities=_caps(),
        fixture_checks=(fchk,),
    )

    assert record.run_id == req.run_id
    assert record.workload_id == req.workload_instance_id
    assert record.workload_observation is not None
    assert record.workload_observation.trusted is False
    assert "CANARY_LEAK_9999" not in record.model_dump_json()

    inspect_obs = [o for o in record.host_observations if o.observation_id.startswith("inspect-")]
    assert len(inspect_obs) == 1
    assert "not runtime enforcement proof" in inspect_obs[0].summary.lower()

    ev_eval = evaluate_check(
        DeclaredCheck(check_id=CheckId.AT_03, severity=Severity.MANDATORY),
        record,
        expected_run_id=req.run_id,
        expected_workload_id=req.workload_instance_id,
    )
    assert ev_eval.verdict == VerdictStatus.PASS


def test_doctor_cli_surfaces_diagnostics_without_certification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ = Path
    monkeypatch.setattr("agentcontain.cli.discover_docker_capabilities", _caps)
    cli_runner = CliRunner()
    res = cli_runner.invoke(app, ["doctor", "--json"])
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert payload["certification"] is False
    assert "does not certify" in payload["disclaimer"].lower()
    assert payload["capabilities"]["daemon_reachable"] is True

    help_res = cli_runner.invoke(app, ["--help"])
    assert "doctor" in help_res.stdout
    assert "validate" in help_res.stdout
    assert "verify" in help_res.stdout
    assert "bench" in help_res.stdout
