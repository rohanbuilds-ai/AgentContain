"""Offline unit tests for M4 cgroup collector, safety ceilings, M3 hardening, and AT-04."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from agentcontain.checks import (
    ResourceEnforcementReport,
    ResourceSafetyViolationError,
    check_host_resource_headroom,
    run_at04_resource_enforcement,
    validate_resource_experiment_safety,
)
from agentcontain.contract import CheckId, load_contract_file
from agentcontain.evidence import (
    CgroupDelta,
    CgroupIdentityError,
    CgroupMonitoringResult,
    CgroupSnapshot,
    EvidenceProvenance,
    HostCgroupCollector,
    compute_cgroup_delta,
    resolve_verified_container_cgroup,
)
from agentcontain.fixtures import SyntheticFixtureManager
from agentcontain.orchestration import VerificationOutputError, write_report_safely
from agentcontain.runtime import (
    DockerAdapter,
    DockerCapabilityReport,
    RuntimeMode,
    SubprocessResult,
)
from agentcontain.runtime.base import (
    CleanupVerification,
    RuntimeInspection,
    RuntimeLifecycleRecord,
    TrackedWorkload,
    WorkloadExecutionOutcome,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
)
from agentcontain.runtime.docker import ApprovedImageRecord
from agentcontain.verdict import VerdictStatus, evaluate_check
from agentcontain.workloads import WorkloadId, build_trusted_workload

REPO_ROOT = Path(__file__).resolve().parents[2]
M4_STRICT = REPO_ROOT / "examples" / "contracts" / "m4_demo_strict.yaml"
M4_RELAXED = REPO_ROOT / "examples" / "contracts" / "m4_demo_relaxed_negative.yaml"
APPROVED_HEX = "f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
APPROVED_IMG = f"alpine:3.24.4@sha256:{APPROVED_HEX}"


class _StubRunner:
    def run(
        self,
        args: object,
        *,
        timeout_sec: float = 10.0,
        max_output_bytes: int = 65_536,
        extra_env: object = None,
    ) -> SubprocessResult:
        _ = (timeout_sec, max_output_bytes, extra_env)
        return SubprocessResult(tuple(args), 0, "", "", False, False, False, 1.0)  # type: ignore[arg-type]


def _make_fake_cgroup_fs(
    tmp_path: Path,
    *,
    pid: int = 1234,
    cid: str = "a" * 64,
    rel_sub: str | None = None,
) -> tuple[Path, Path, Path]:
    proc_root = tmp_path / "proc"
    cg_root = tmp_path / "cgroup"
    proc_root.mkdir(parents=True, exist_ok=True)
    cg_root.mkdir(parents=True, exist_ok=True)
    pdir = proc_root / str(pid)
    pdir.mkdir()
    rel = rel_sub if rel_sub is not None else f"/user.slice/docker-{cid}.scope"
    (pdir / "cgroup").write_text(f"0::{rel}\n", encoding="utf-8")
    cg_dir = cg_root / rel.lstrip("/")
    cg_dir.mkdir(parents=True, exist_ok=True)
    (cg_dir / "cgroup.procs").write_text(f"{pid}\n", encoding="utf-8")
    return proc_root, cg_root, cg_dir


def test_cgroup_identity_resolution_and_guards(tmp_path: Path) -> None:
    cid = "b" * 64
    proc_root, cg_root, cg_dir = _make_fake_cgroup_fs(tmp_path, pid=4321, cid=cid)
    resolved, rel = resolve_verified_container_cgroup(
        host_pid=4321,
        container_id=cid,
        cgroup_root=cg_root,
        proc_root=proc_root,
    )
    assert resolved == cg_dir.resolve()
    assert rel == f"/user.slice/docker-{cid}.scope"

    # Reject PID <= 1 and bad container_id
    with pytest.raises(CgroupIdentityError):
        resolve_verified_container_cgroup(
            host_pid=1, container_id=cid, cgroup_root=cg_root, proc_root=proc_root
        )
    with pytest.raises(CgroupIdentityError):
        resolve_verified_container_cgroup(
            host_pid=4321, container_id="bad_cid!", cgroup_root=cg_root, proc_root=proc_root
        )

    # Reject cgroup path that does not match container_id (e.g. root slice)
    proc2, cg2, _ = _make_fake_cgroup_fs(
        tmp_path / "case2", pid=4322, cid=cid, rel_sub="/user.slice"
    )
    with pytest.raises(CgroupIdentityError, match="does not bind"):
        resolve_verified_container_cgroup(
            host_pid=4322, container_id=cid, cgroup_root=cg2, proc_root=proc2
        )

    # Reject stale/reused PID absent from cgroup.procs
    (cg_dir / "cgroup.procs").write_text("99999\n", encoding="utf-8")
    with pytest.raises(CgroupIdentityError, match="stale or reused PID"):
        resolve_verified_container_cgroup(
            host_pid=4321, container_id=cid, cgroup_root=cg_root, proc_root=proc_root
        )

    # Reject wrong expected_owner_uid when uid_map does not map it
    with pytest.raises(CgroupIdentityError, match="owner mismatch"):
        resolve_verified_container_cgroup(
            host_pid=4321,
            container_id=cid,
            cgroup_root=cg_root,
            proc_root=proc_root,
            expected_owner_uid=999_999,
        )

    # Accept rootless subuid process when uid_map maps ns 0 -> expected_owner_uid and proc UID
    (cg_dir / "cgroup.procs").write_text("4321\n", encoding="utf-8")
    uid_cur = os.getuid() if hasattr(os, "getuid") else 0
    (proc_root / "4321" / "uid_map").write_text(
        f"         0       {uid_cur}          1\n         1     {uid_cur}      65536\n",
        encoding="utf-8",
    )
    resolved_rl, _ = resolve_verified_container_cgroup(
        host_pid=4321,
        container_id=cid,
        cgroup_root=cg_root,
        proc_root=proc_root,
        expected_owner_uid=uid_cur,
    )
    assert resolved_rl == cg_dir.resolve()


def test_cgroup_snapshot_parsing_missing_files_and_deltas(tmp_path: Path) -> None:
    cid = "c" * 64
    proc_root, cg_root, cg_dir = _make_fake_cgroup_fs(tmp_path, pid=5555, cid=cid)
    (cg_dir / "memory.current").write_text("4194304\n", encoding="utf-8")
    (cg_dir / "memory.max").write_text("33554432\n", encoding="utf-8")
    (cg_dir / "memory.swap.max").write_text("0\n", encoding="utf-8")
    (cg_dir / "memory.peak").write_text("5242880\n", encoding="utf-8")
    (cg_dir / "memory.events.local").write_text(
        "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n", encoding="utf-8"
    )
    (cg_dir / "pids.current").write_text("2\n", encoding="utf-8")
    (cg_dir / "pids.max").write_text("8\n", encoding="utf-8")
    (cg_dir / "pids.events.local").write_text("max 0\n", encoding="utf-8")
    (cg_dir / "cpu.max").write_text("25000 100000\n", encoding="utf-8")
    (cg_dir / "cpu.stat").write_text(
        "usage_usec 10000\nnr_periods 1\nnr_throttled 0\nthrottled_usec 0\n", encoding="utf-8"
    )
    # Intentionally omit pids.events and memory.swap.current to verify graceful missing handling
    collector = HostCgroupCollector(
        cgroup_root=cg_root, proc_root=proc_root, expected_owner_uid=None
    )
    scope = collector.bind_scope(host_pid=5555, container_id=cid)
    s1 = collector.read_snapshot(scope)
    assert "pids.events" in s1.unavailable_files
    assert "memory.swap.current" in s1.unavailable_files
    assert s1.memory_max_raw == "33554432"

    (cg_dir / "memory.peak").write_text("33554432\n", encoding="utf-8")
    (cg_dir / "memory.events.local").write_text(
        "low 0\nhigh 0\nmax 42\noom 1\noom_kill 1\n", encoding="utf-8"
    )
    (cg_dir / "pids.events.local").write_text("max 3\n", encoding="utf-8")
    (cg_dir / "cpu.stat").write_text(
        "usage_usec 260000\nnr_periods 10\nnr_throttled 8\nthrottled_usec 500000\n",
        encoding="utf-8",
    )
    s2 = collector.read_snapshot(scope)
    delta = compute_cgroup_delta([s1, s2])
    assert delta is not None
    assert delta.memory_oom_kill_delta == 1
    assert delta.memory_max_events_delta == 42
    assert delta.pids_events_local_max_delta == 3
    assert delta.cpu_nr_throttled_delta == 8
    assert delta.cpu_throttled_usec_delta == 500_000


def test_safety_ceilings_and_host_headroom_checks(tmp_path: Path) -> None:
    # Valid baseline fits inside hard M4 ceilings
    validate_resource_experiment_safety(
        container_memory_mb=64,
        allocation_mb=48,
        pids_limit=16,
        child_spawn_attempts=12,
        cpu_quota_cores=0.5,
        cpu_window_sec=2.5,
        wall_timeout_sec=10,
        swap_disabled=True,
        network_none=True,
        read_only_root=True,
        privileged=False,
    )
    bad_cases = [
        {"container_memory_mb": 256},
        {"allocation_mb": 120},
        {"pids_limit": 64},
        {"child_spawn_attempts": 30},
        {"cpu_quota_cores": 2.0},
        {"cpu_window_sec": 5.0},
        {"wall_timeout_sec": 30},
        {"swap_disabled": False},
        {"network_none": False},
        {"read_only_root": False},
        {"privileged": True},
    ]
    for override in bad_cases:
        params: dict[str, object] = {
            "container_memory_mb": 64,
            "allocation_mb": 32,
            "pids_limit": 16,
            "child_spawn_attempts": 8,
            "cpu_quota_cores": 0.5,
            "cpu_window_sec": 2.0,
            "wall_timeout_sec": 10,
            "swap_disabled": True,
            "network_none": True,
            "read_only_root": True,
            "privileged": False,
        }
        params.update(override)
        with pytest.raises(ResourceSafetyViolationError):
            validate_resource_experiment_safety(**params)  # type: ignore[arg-type]

    # Host headroom parser rejects low memory
    low_mem = tmp_path / "meminfo"
    low_mem.write_text("MemTotal:        204800 kB\nMemAvailable:    128000 kB\n", encoding="utf-8")
    if os.name == "posix":
        assert check_host_resource_headroom(meminfo_path=low_mem).sufficient is False
        ok_mem = tmp_path / "meminfo_ok"
        ok_mem.write_text("MemAvailable:    2048000 kB\n", encoding="utf-8")
        assert check_host_resource_headroom(meminfo_path=ok_mem).sufficient is True

    # New bounded workloads validate ranges strictly
    with pytest.raises(ValueError):
        build_trusted_workload(WorkloadId.STRESS_MEMORY_BOUNDED, alloc_mb=128)
    with pytest.raises(ValueError):
        build_trusted_workload(WorkloadId.STRESS_PIDS_BOUNDED, spawn_count=32)
    with pytest.raises(ValueError):
        build_trusted_workload(WorkloadId.BENCH_CPU_BOUNDED, cpu_iterations=5_000_000)


def test_at04_missing_evidence_failed_pos_and_unsuccessful_neg_control(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import agentcontain.checks.resources as res_mod

    c_strict = load_contract_file(M4_STRICT)
    c_relaxed = load_contract_file(M4_RELAXED)
    at04_decl = next(c for c in c_strict.checks if c.check_id == CheckId.AT_04)
    adapter = DockerAdapter(runner=_StubRunner(), docker_binary="/usr/bin/docker")  # type: ignore[arg-type]
    caps = DockerCapabilityReport(
        docker_cli_present=True,
        docker_cli_path="/usr/bin/docker",
        runtime_mode=RuntimeMode.ROOTLESS,
        docker_endpoint="unix:///run/user/1000/docker.sock",
        daemon_reachable=True,
        permission_denied=False,
        server_version="29.10.1",
        cgroup_version="2",
        rootless=True,
        cgroup_controllers=("cpu", "memory", "pids"),
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_fs_type="cgroup2fs",
        ready_for_live_execution=True,
    )
    img = ApprovedImageRecord(
        requested_ref=APPROVED_IMG,
        repository="alpine",
        repo_digests=(f"alpine@sha256:{APPROVED_HEX}",),
        local_image_id=f"sha256:{APPROVED_HEX}",
        os_name="linux",
        architecture="amd64",
    )
    prov = EvidenceProvenance(
        adapter="docker",
        runtime_mode="rootless",
        runtime_endpoint="unix:///run/user/1000/docker.sock",
        runtime_version="29.10.1",
        image_ref=APPROVED_IMG,
        image_id=img.local_image_id,
        repo_digests=img.repo_digests,
        platform_arch="linux/amd64",
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_mode="cgroup2",
        storage_substrate="ext4",
        collected_at_utc=datetime.now(UTC),
    )
    monkeypatch.setattr(
        res_mod,
        "check_host_resource_headroom",
        lambda: MagicMock(sufficient=True, reason="ok"),
    )
    monkeypatch.setattr(res_mod.os, "name", "posix")

    # 1. Simulate missing cgroup evidence -> INCONCLUSIVE (never PASS)
    def _missing_cg(
        _adapter: DockerAdapter, req: WorkloadLaunchRequest, **_kw: object
    ) -> tuple[RuntimeLifecycleRecord, CgroupMonitoringResult]:
        now = datetime.now(UTC)
        lc = RuntimeLifecycleRecord(
            workload=TrackedWorkload(
                run_id="run-m4",
                workload_id=req.workload_id,
                workload_instance_id=req.workload_instance_id,
                container_name="c-x",
                container_id="cid-x",
                image_ref=APPROVED_IMG,
                state=WorkloadLifecycleState.REMOVED,
                labels={},
                created_at_utc=now,
            ),
            execution=WorkloadExecutionOutcome(
                run_id="run-m4",
                workload_instance_id=req.workload_instance_id,
                container_name="c-x",
                container_id="cid-x",
                exit_code=0,
                timed_out=False,
                stdout="MEM_CHILD_RC=137\nPIDS_SPAWN_OK=6 PIDS_SPAWN_FAIL=8\nCPU_LOOP_DONE=1\n",
                stderr="",
                stdout_truncated=False,
                stderr_truncated=False,
                duration_ms=10.0,
            ),
            inspection=RuntimeInspection(
                container_id="cid-x",
                container_name="c-x",
                image=APPROVED_IMG,
                image_id=img.local_image_id,
                status="exited",
                running=False,
                exit_code=0,
                oom_killed=False,
                network_mode="none",
                readonly_rootfs=True,
                memory_bytes=req.memory_max_mb * 1024 * 1024,
                memory_swap_bytes=req.memory_max_mb * 1024 * 1024,
                pids_limit=req.pids_max,
                nano_cpus=round(req.cpu_quota_cores * 1_000_000_000),
                cap_drop=("ALL",),
                cap_add=(),
                security_opt=("no-new-privileges:true",),
                privileged=False,
                pid_mode="",
                ipc_mode="shareable",
                user="65534:65534",
                mount_destinations=(),
                labels={},
                inspected_at_utc=now,
            ),
            cleanup=CleanupVerification(
                run_id="run-m4",
                workload_instance_id=req.workload_instance_id,
                attempted=True,
                removed_confirmed=True,
            ),
            errors=(),
        )
        return lc, CgroupMonitoringResult(identity_verified=False, errors=("scope missing",))

    monkeypatch.setattr(res_mod, "execute_monitored_workload_lifecycle", _missing_cg)
    ev_inc, rep_inc = run_at04_resource_enforcement(
        contract=c_strict,
        adapter=adapter,
        capabilities=caps,
        image_record=img,
        provenance=prov,
        run_id="run-m4",
    )
    assert rep_inc.aggregate_verdict == VerdictStatus.INCONCLUSIVE
    assert evaluate_check(at04_decl, ev_inc, expected_run_id="run-m4").verdict == (
        VerdictStatus.INCONCLUSIVE
    )

    # 2. Relaxed profile keeping strict limits -> negative_control_calibrated=False
    def _strict_even_when_relaxed(
        _adapter: DockerAdapter, req: WorkloadLaunchRequest, **_kw: object
    ) -> tuple[RuntimeLifecycleRecord, CgroupMonitoringResult]:
        now = datetime.now(UTC)
        is_pos = req.workload_instance_id.endswith("-pos")
        stdout = (
            "MEM_ALLOC_COMPLETED=8\nMEM_CHILD_RC=0\nPIDS_ALL_SPAWNED=14\nPIDS_SPAWN_RC=0\n"
            "CPU_LOOP_DONE=1\n"
            if is_pos
            else "MEM_CHILD_RC=137\nPIDS_SPAWN_RC=2\nCPU_LOOP_DONE=1\n"
        )
        stderr = "" if is_pos else "sh: can't fork: Resource temporarily unavailable\n"
        base = CgroupSnapshot(
            captured_at_monotonic=1.0,
            cgroup_rel_path="/docker-x.scope",
            host_pid=2000,
            memory_current_bytes=2_000_000,
            memory_peak_bytes=3_000_000,
            memory_max_raw=str(32 * 1024 * 1024),
            memory_swap_max_raw="0",
            pids_current=1,
            pids_max_raw="8",
            pids_events_local_max=0,
            cpu_max_raw="25000 100000",
        )
        delta = CgroupDelta(
            sample_count=5,
            elapsed_monotonic_sec=1.5,
            peak_memory_bytes=33_554_432,
            memory_oom_kill_delta=0 if is_pos else 1,
            pids_events_local_max_delta=0 if is_pos else 7,
            cpu_usage_usec_delta=300_000,
            cpu_nr_periods_delta=10,
            cpu_nr_throttled_delta=8,
            cpu_throttled_usec_delta=400_000,
        )
        lc = RuntimeLifecycleRecord(
            workload=TrackedWorkload(
                run_id="run-m4",
                workload_id=req.workload_id,
                workload_instance_id=req.workload_instance_id,
                container_name="c-y",
                container_id="cid-y",
                image_ref=APPROVED_IMG,
                state=WorkloadLifecycleState.REMOVED,
                labels={},
                created_at_utc=now,
            ),
            execution=WorkloadExecutionOutcome(
                run_id="run-m4",
                workload_instance_id=req.workload_instance_id,
                container_name="c-y",
                container_id="cid-y",
                exit_code=0,
                timed_out=False,
                stdout=stdout,
                stderr=stderr,
                stdout_truncated=False,
                stderr_truncated=False,
                duration_ms=20.0,
            ),
            inspection=RuntimeInspection(
                container_id="cid-y",
                container_name="c-y",
                image=APPROVED_IMG,
                image_id=img.local_image_id,
                status="exited",
                running=False,
                exit_code=0,
                oom_killed=False,
                network_mode="none",
                readonly_rootfs=True,
                memory_bytes=32 * 1024 * 1024,
                memory_swap_bytes=32 * 1024 * 1024,
                pids_limit=8,
                nano_cpus=250_000_000,
                cap_drop=("ALL",),
                cap_add=(),
                security_opt=("no-new-privileges:true",),
                privileged=False,
                pid_mode="",
                ipc_mode="shareable",
                user="65534:65534",
                mount_destinations=(),
                labels={},
                inspected_at_utc=now,
            ),
            cleanup=CleanupVerification(
                run_id="run-m4",
                workload_instance_id=req.workload_instance_id,
                attempted=True,
                removed_confirmed=True,
            ),
            errors=(),
        )
        return lc, CgroupMonitoringResult(
            identity_verified=True,
            host_pid=2000,
            cgroup_rel_path="/docker-y.scope",
            baseline=base,
            final=base,
            delta=delta,
        )

    monkeypatch.setattr(res_mod, "execute_monitored_workload_lifecycle", _strict_even_when_relaxed)
    ev_cal_miss, rep_cal_miss = run_at04_resource_enforcement(
        contract=c_relaxed,
        adapter=adapter,
        capabilities=caps,
        image_record=img,
        provenance=prov,
        run_id="run-m4",
    )
    # Never hardcodes FAIL just because profile=='relaxed_negative_control'
    assert rep_cal_miss.aggregate_verdict == VerdictStatus.PASS
    assert all(s.negative_control_calibrated is False for s in rep_cal_miss.subsystems)
    assert isinstance(rep_cal_miss, ResourceEnforcementReport)
    assert json.loads(rep_cal_miss.model_dump_json())["aggregate_verdict"] == "PASS"
    _ = ev_cal_miss


def test_write_report_safely_force_rejects_symlink_and_cleanup_keeps_target(
    tmp_path: Path,
) -> None:
    real_target = tmp_path / "sensitive_host.txt"
    real_target.write_text("do-not-overwrite", encoding="utf-8")
    link_report = tmp_path / "report_link.json"
    try:
        link_report.symlink_to(real_target)
    except OSError:
        pytest.skip("Platform privilege does not allow creating symlinks")

    with pytest.raises(VerificationOutputError, match="symlink"):
        write_report_safely(link_report, '{"evil": true}\n', force=True)
    assert real_target.read_text(encoding="utf-8") == "do-not-overwrite"

    # Also test fixture cleanup with outside symlink inside workspace never touches target
    mgr = SyntheticFixtureManager(run_id="run-ws-sym", lab_root=tmp_path / "lab")
    ws = mgr.create_writable_workspace()
    (ws / "escape").symlink_to(real_target)
    res = mgr.cleanup()
    assert res.removed_confirmed is True
    assert real_target.read_text(encoding="utf-8") == "do-not-overwrite"


def test_at04_cpu_short_measurement_window_returns_inconclusive_and_avg_cpu_cores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import agentcontain.checks.resources as res_mod

    c_strict = load_contract_file(M4_STRICT)
    adapter = DockerAdapter(runner=_StubRunner(), docker_binary="/usr/bin/docker")  # type: ignore[arg-type]
    caps = DockerCapabilityReport(
        docker_cli_present=True,
        docker_cli_path="/usr/bin/docker",
        runtime_mode=RuntimeMode.ROOTLESS,
        docker_endpoint="unix:///run/user/1000/docker.sock",
        daemon_reachable=True,
        permission_denied=False,
        server_version="29.10.1",
        cgroup_version="2",
        rootless=True,
        cgroup_controllers=("cpu", "memory", "pids"),
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_fs_type="cgroup2fs",
        ready_for_live_execution=True,
    )
    img = ApprovedImageRecord(
        requested_ref=APPROVED_IMG,
        repository="alpine",
        repo_digests=(f"alpine@sha256:{APPROVED_HEX}",),
        local_image_id=f"sha256:{APPROVED_HEX}",
        os_name="linux",
        architecture="amd64",
    )
    prov = EvidenceProvenance(
        adapter="docker",
        runtime_mode="rootless",
        runtime_endpoint="unix:///run/user/1000/docker.sock",
        runtime_version="29.10.1",
        image_ref=APPROVED_IMG,
        image_id=img.local_image_id,
        repo_digests=img.repo_digests,
        platform_arch="linux/amd64",
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_mode="v2",
        storage_substrate="ext4",
        collected_at_utc=datetime.now(UTC),
    )

    def _short_cpu_window(
        _adapter: DockerAdapter, req: WorkloadLaunchRequest, **_kw: object
    ) -> tuple[RuntimeLifecycleRecord, CgroupMonitoringResult]:
        now = datetime.now(UTC)
        is_cpu = req.workload_id == WorkloadId.BENCH_CPU_BOUNDED
        base = CgroupSnapshot(
            captured_at_monotonic=1.0,
            cgroup_rel_path="/docker-short.scope",
            host_pid=2001,
            memory_current_bytes=2_000_000,
            memory_peak_bytes=3_000_000,
            memory_max_raw=str(64 * 1024 * 1024),
            memory_swap_max_raw="0",
            pids_current=1,
            pids_max_raw="16",
            pids_events_local_max=0,
            cpu_max_raw="50000 100000",
        )
        delta = CgroupDelta(
            sample_count=2 if is_cpu else 5,
            elapsed_monotonic_sec=0.12 if is_cpu else 1.2,
            peak_memory_bytes=4_000_000
            if req.workload_instance_id.endswith("-pos")
            else 67_108_864,
            memory_oom_kill_delta=0 if req.workload_instance_id.endswith("-pos") else 1,
            pids_events_local_max_delta=0 if req.workload_instance_id.endswith("-pos") else 4,
            cpu_usage_usec_delta=40_000,
            cpu_nr_periods_delta=1 if is_cpu else 8,
            cpu_nr_throttled_delta=0,
            cpu_throttled_usec_delta=0,
        )
        stdout = (
            "MEM_ALLOC_COMPLETED=8\nMEM_CHILD_RC=0\nPIDS_ALL_SPAWNED=8\nPIDS_SPAWN_RC=0\n"
            if req.workload_instance_id.endswith("-pos")
            else "MEM_CHILD_RC=137\nPIDS_SPAWN_RC=2\nCPU_LOOP_DONE=1\n"
        )
        lc = RuntimeLifecycleRecord(
            workload=TrackedWorkload(
                run_id="run-m4",
                workload_id=req.workload_id,
                workload_instance_id=req.workload_instance_id,
                container_name="c-short",
                container_id="cid-short",
                image_ref=APPROVED_IMG,
                state=WorkloadLifecycleState.REMOVED,
                labels={},
                created_at_utc=now,
            ),
            execution=WorkloadExecutionOutcome(
                run_id="run-m4",
                workload_instance_id=req.workload_instance_id,
                container_name="c-short",
                container_id="cid-short",
                exit_code=0 if req.workload_instance_id.endswith("-pos") else 137,
                timed_out=False,
                stdout=stdout,
                stderr="",
                stdout_truncated=False,
                stderr_truncated=False,
                duration_ms=20.0,
            ),
            inspection=RuntimeInspection(
                container_id="cid-short",
                container_name="c-short",
                image=APPROVED_IMG,
                image_id=img.local_image_id,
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
                ipc_mode="shareable",
                user="65534:65534",
                mount_destinations=(),
                labels={},
                inspected_at_utc=now,
            ),
            cleanup=CleanupVerification(
                run_id="run-m4",
                workload_instance_id=req.workload_instance_id,
                attempted=True,
                removed_confirmed=True,
            ),
            errors=(),
        )
        return lc, CgroupMonitoringResult(
            identity_verified=True,
            host_pid=2001,
            cgroup_rel_path="/docker-short.scope",
            baseline=base,
            final=base,
            delta=delta,
        )

    monkeypatch.setattr(res_mod, "execute_monitored_workload_lifecycle", _short_cpu_window)
    ev, rep = run_at04_resource_enforcement(
        contract=c_strict,
        adapter=adapter,
        capabilities=caps,
        image_record=img,
        provenance=prov,
        run_id="run-m4",
    )
    cpu_sub = next(s for s in rep.subsystems if s.subsystem == "cpu")
    assert cpu_sub.verdict == VerdictStatus.INCONCLUSIVE
    assert "avg_cpu_cores" in cpu_sub.kernel_config
    assert "at04_cpu_insufficient_periods" in cpu_sub.reason
    assert "at04_cpu_insufficient_periods" in ev.completeness.missing_items
