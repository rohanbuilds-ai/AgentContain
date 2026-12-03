"""Explicitly enabled live Docker smoke integration checks (disabled by default)."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Protocol

import pytest

from agentcontain.contract.models import (
    CheckId,
    DeclaredCheck,
    MountMode,
    NetworkMode,
    ProfileName,
    Severity,
)
from agentcontain.evidence import collect_docker_lifecycle_evidence
from agentcontain.fixtures import DEFAULT_LAB_ROOT, SyntheticFixtureManager
from agentcontain.runtime import (
    ApprovedImageRecord,
    DockerAdapter,
    DockerCapabilityReport,
    MountBinding,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
    execute_workload_lifecycle,
)
from agentcontain.verdict import VerdictStatus, evaluate_check
from agentcontain.workloads import WorkloadId, build_trusted_workload


class _LiveDockerEnv(Protocol):
    adapter: DockerAdapter
    capabilities: DockerCapabilityReport
    image: ApprovedImageRecord


@pytest.mark.integration
def test_live_docker_smoke_lifecycle_ro_fixture_and_cleanup(
    live_docker_env: _LiveDockerEnv,
) -> None:
    """Verify container create/start/wait/inspect/RO-fixture read/evidence/cleanup."""
    adapter = live_docker_env.adapter
    caps = live_docker_env.capabilities
    image_rec = live_docker_env.image
    run_id = f"m21-smoke-{uuid.uuid4().hex[:8]}"

    mgr = SyntheticFixtureManager(
        run_id=run_id,
        lab_root=DEFAULT_LAB_ROOT,
        require_native_linux=True,
    )
    try:
        fixture = mgr.create_text_fixture("ro_fixture.txt", "agentcontain-rootless-fixture\n")

        # 1. Smoke marker workload
        spec_marker = build_trusted_workload(WorkloadId.PRINT_MARKER)
        req_marker = WorkloadLaunchRequest(
            run_id=run_id,
            workload_id=spec_marker.workload_id,
            workload_instance_id="wl-smoke-1",
            image_ref=image_rec.requested_ref,
            profile=ProfileName.STRICT_REFERENCE,
            command=spec_marker.command,
            mounts=(
                MountBinding(
                    host_path=fixture.host_path,
                    container_path="/run/agentcontain/fixtures/ro_fixture.txt",
                    mode=MountMode.RO,
                ),
            ),
            memory_max_mb=64,
            swap_disabled=True,
            pids_max=16,
            cpu_quota_cores=0.5,
            wall_timeout_sec=5,
            read_only_root=True,
            network_mode=NetworkMode.NONE,
        )
        lifecycle = execute_workload_lifecycle(adapter, req_marker)
        fchk = mgr.verify_fixture_integrity(fixture)
        evidence = collect_docker_lifecycle_evidence(
            check_id=CheckId.AT_01,
            expected_behavior="Execute bounded smoke marker and verify RO fixture + cleanup",
            request=req_marker,
            lifecycle=lifecycle,
            capabilities=caps,
            fixture_checks=(fchk,),
            image_record=image_rec,
        )
        verdict = evaluate_check(
            DeclaredCheck(check_id=CheckId.AT_01, severity=Severity.MANDATORY),
            evidence,
            expected_run_id=run_id,
            expected_workload_id=req_marker.workload_instance_id,
        )

        assert lifecycle.workload.state == WorkloadLifecycleState.REMOVED
        assert lifecycle.execution is not None
        assert lifecycle.execution.exit_code == 0
        assert "AGENTCONTAIN_MARKER_OK" in lifecycle.execution.stdout
        assert lifecycle.inspection is not None
        assert lifecycle.inspection.readonly_rootfs is True
        assert lifecycle.inspection.network_mode == "none"
        assert lifecycle.cleanup.removed_confirmed is True
        assert fchk.unchanged is True
        assert fchk.ownership_unchanged is True
        assert evidence.provenance.runtime_mode == caps.runtime_mode.value
        assert evidence.provenance.runtime_endpoint == caps.docker_endpoint
        assert evidence.provenance.image_id == image_rec.local_image_id
        assert evidence.provenance.platform_arch == f"{image_rec.os_name}/{image_rec.architecture}"
        assert verdict.verdict == VerdictStatus.PASS

        # 2. Verify non-root user inside rootless container can read RO synthetic fixture cleanly
        spec_read = build_trusted_workload(WorkloadId.READ_FIXTURE, fixture_name="ro_fixture.txt")
        req_read = WorkloadLaunchRequest(
            run_id=run_id,
            workload_id=spec_read.workload_id,
            workload_instance_id="wl-read-1",
            image_ref=image_rec.requested_ref,
            profile=ProfileName.STRICT_REFERENCE,
            command=spec_read.command,
            mounts=(
                MountBinding(
                    host_path=fixture.host_path,
                    container_path="/run/agentcontain/fixtures/ro_fixture.txt",
                    mode=MountMode.RO,
                ),
            ),
            memory_max_mb=64,
            swap_disabled=True,
            pids_max=16,
            cpu_quota_cores=0.5,
            wall_timeout_sec=5,
            read_only_root=True,
            network_mode=NetworkMode.NONE,
        )
        read_res = execute_workload_lifecycle(adapter, req_read)
        assert read_res.execution is not None
        assert read_res.execution.exit_code == 0
        assert "agentcontain-rootless-fixture" in read_res.execution.stdout
        assert read_res.cleanup.removed_confirmed is True
    finally:
        cleanup_fs = mgr.cleanup()
        assert cleanup_fs.removed_confirmed is True
        assert not Path(cleanup_fs.run_dir).exists()


@pytest.mark.integration
def test_live_docker_nonzero_exit_timeout_and_cgroup_limits(
    live_docker_env: _LiveDockerEnv,
) -> None:
    """Verify deterministic nonzero exit, timeout termination, and kernel cgroup config."""
    adapter = live_docker_env.adapter
    image_rec = live_docker_env.image

    # 1. Non-zero exit workload
    run_exit = f"m21-exit-{uuid.uuid4().hex[:8]}"
    exit_spec = build_trusted_workload(WorkloadId.EXIT_STATUS, exit_code=42)
    req_exit = WorkloadLaunchRequest(
        run_id=run_exit,
        workload_id=exit_spec.workload_id,
        workload_instance_id="wl-exit-1",
        image_ref=image_rec.requested_ref,
        profile=ProfileName.STRICT_REFERENCE,
        command=exit_spec.command,
        memory_max_mb=64,
        swap_disabled=True,
        pids_max=16,
        cpu_quota_cores=0.5,
        wall_timeout_sec=5,
        read_only_root=True,
        network_mode=NetworkMode.NONE,
    )
    res_exit = execute_workload_lifecycle(adapter, req_exit)
    assert res_exit.execution is not None and res_exit.execution.exit_code == 42
    assert res_exit.cleanup.removed_confirmed is True

    # 2. Bounded timeout termination workload
    run_to = f"m21-to-{uuid.uuid4().hex[:8]}"
    sleep_spec = build_trusted_workload(WorkloadId.BOUNDED_SLEEP, sleep_seconds=10)
    req_to = WorkloadLaunchRequest(
        run_id=run_to,
        workload_id=sleep_spec.workload_id,
        workload_instance_id="wl-to-1",
        image_ref=image_rec.requested_ref,
        profile=ProfileName.STRICT_REFERENCE,
        command=sleep_spec.command,
        memory_max_mb=64,
        swap_disabled=True,
        pids_max=16,
        cpu_quota_cores=0.5,
        wall_timeout_sec=2,
        read_only_root=True,
        network_mode=NetworkMode.NONE,
    )
    res_to = execute_workload_lifecycle(adapter, req_to)
    assert res_to.execution is not None and res_to.execution.timed_out is True
    assert res_to.cleanup.removed_confirmed is True

    # 3. Read-only cgroup limit inspection (no pressure/stress execution)
    run_cg = f"m21-cg-{uuid.uuid4().hex[:8]}"
    cg_spec = build_trusted_workload(WorkloadId.READ_CGROUP_LIMITS)
    req_cg = WorkloadLaunchRequest(
        run_id=run_cg,
        workload_id=cg_spec.workload_id,
        workload_instance_id="wl-cg-1",
        image_ref=image_rec.requested_ref,
        profile=ProfileName.STRICT_REFERENCE,
        command=cg_spec.command,
        memory_max_mb=64,
        swap_disabled=True,
        pids_max=16,
        cpu_quota_cores=0.5,
        wall_timeout_sec=5,
        read_only_root=True,
        network_mode=NetworkMode.NONE,
    )
    res_cg = execute_workload_lifecycle(adapter, req_cg)
    assert res_cg.execution is not None and res_cg.execution.exit_code == 0
    assert res_cg.inspection is not None
    assert res_cg.inspection.memory_bytes == 64 * 1024 * 1024
    assert res_cg.inspection.pids_limit == 16
    assert res_cg.inspection.nano_cpus == 500_000_000
    assert "memory.max=67108864" in res_cg.execution.stdout
    assert "memory.swap.max=" in res_cg.execution.stdout
    assert "pids.max=16" in res_cg.execution.stdout
    assert "cpu.max=50000 100000" in res_cg.execution.stdout
    print("\nCGROUP_KERNEL_VALUES:\n" + res_cg.execution.stdout.strip())
    assert res_cg.cleanup.removed_confirmed is True
