"""Bounded M4 resource enforcement verification (AT-04: Memory, PIDs, CPU quota)."""

from __future__ import annotations

import os
import re
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictStr

from agentcontain.checks.safety import (
    MAX_CHILD_TASK_ATTEMPTS,
    MAX_LAB_CONTAINER_MEMORY_MB,
    MAX_LAB_CPU_QUOTA_CORES,
    MAX_LAB_PIDS_LIMIT,
    MAX_SYNTHETIC_ALLOCATION_MB,
    LaboratorySafetyCeilings,
    ResourceSafetyViolationError,
    check_host_resource_headroom,
    get_laboratory_safety_ceilings,
    validate_resource_experiment_safety,
)
from agentcontain.contract.models import AgentContainContract, CheckId, NetworkMode, ProfileName
from agentcontain.evidence import (
    CgroupDelta,
    CgroupSnapshot,
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostCgroupCollector,
    HostObservation,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
    execute_monitored_workload_lifecycle,
)
from agentcontain.evidence.models import ScalarEvidenceValue
from agentcontain.runtime import DockerAdapter, DockerCapabilityReport, WorkloadLaunchRequest
from agentcontain.runtime.docker import ApprovedImageRecord
from agentcontain.verdict import VerdictStatus
from agentcontain.workloads import WorkloadId, build_trusted_workload

_PIDS_RC_RE = re.compile(r"PIDS_SPAWN_RC=(\d+)")
_MEM_RC_RE = re.compile(r"MEM_CHILD_RC=(\d+)")

# Testable margins inside hard lab ceilings (prevents unsafe overflow or indistinguishable gaps)
_MAX_TESTABLE_MEMORY_CONTRACT_MB = 76
_MAX_TESTABLE_PIDS_CONTRACT = 20
_MAX_TESTABLE_CPU_STRICT_CORES = 0.70
_STRICT_CPU_ITERATIONS = 650_000


class _StrictResourceModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ResourceSubsystemResult(_StrictResourceModel):
    """Independently observed verification result for one cgroup v2 resource controller."""

    subsystem: Literal["memory", "pids", "cpu"]
    verdict: VerdictStatus
    expected_property: StrictStr
    requested_config: dict[StrictStr, ScalarEvidenceValue]
    daemon_config: dict[StrictStr, ScalarEvidenceValue]
    kernel_config: dict[StrictStr, ScalarEvidenceValue]
    baseline_snapshot: CgroupSnapshot | None = None
    final_snapshot: CgroupSnapshot | None = None
    delta: CgroupDelta | None = None
    measurement_duration_ms: StrictFloat
    positive_control_passed: StrictBool
    positive_control_summary: StrictStr
    negative_control_calibrated: StrictBool | None = None
    negative_control_summary: StrictStr | None = None
    cleanup_confirmed: StrictBool
    reason: StrictStr
    limitations: tuple[StrictStr, ...] = Field(default_factory=tuple)


class ResourceEnforcementReport(_StrictResourceModel):
    """Aggregate M4 AT-04 enforcement summary attached to ConformanceReport."""

    aggregate_verdict: VerdictStatus
    evidence_origin: StrictStr = "host_independent_cgroup_v2"
    safety_ceilings: LaboratorySafetyCeilings
    subsystems: tuple[ResourceSubsystemResult, ...]
    claim_limitations: tuple[StrictStr, ...] = Field(default_factory=tuple)


def _aggregate_subsystem_verdict(subsystems: list[ResourceSubsystemResult]) -> VerdictStatus:
    verdicts = [s.verdict for s in subsystems]
    if not verdicts:
        return VerdictStatus.INCONCLUSIVE
    for state in (
        VerdictStatus.FAIL,
        VerdictStatus.ERROR,
        VerdictStatus.UNSUPPORTED,
        VerdictStatus.INCONCLUSIVE,
    ):
        if state in verdicts:
            return state
    return VerdictStatus.PASS


def _parse_cpu_quota_usec(cpu_max_raw: str | None) -> tuple[int | None, int | None]:
    if not cpu_max_raw:
        return None, None
    parts = cpu_max_raw.strip().split()
    if len(parts) != 2:
        return None, None
    quota = None if parts[0] == "max" else int(parts[0])
    period = int(parts[1])
    return quota, period


def _build_safe_resource_request(
    *,
    run_id: str,
    workload_id: WorkloadId,
    instance_id: str,
    image_ref: str,
    profile: ProfileName,
    command: tuple[str, ...],
    memory_mb: int,
    alloc_mb: int = 0,
    pids_limit: int,
    spawn_count: int = 0,
    cpu_cores: float,
    cpu_window_sec: float = 0.0,
    wall_timeout_sec: int,
    contract: AgentContainContract,
) -> WorkloadLaunchRequest:
    validate_resource_experiment_safety(
        container_memory_mb=memory_mb,
        allocation_mb=alloc_mb,
        pids_limit=pids_limit,
        child_spawn_attempts=spawn_count,
        cpu_quota_cores=cpu_cores,
        cpu_window_sec=cpu_window_sec,
        wall_timeout_sec=wall_timeout_sec,
        swap_disabled=True,
        network_none=True,
        read_only_root=True,
        privileged=False,
    )
    lc = contract.expectations.lifecycle
    return WorkloadLaunchRequest(
        run_id=run_id,
        workload_id=workload_id,
        workload_instance_id=instance_id,
        image_ref=image_ref,
        profile=profile,
        command=command,
        mounts=(),
        memory_max_mb=memory_mb,
        swap_disabled=True,
        pids_max=pids_limit,
        cpu_quota_cores=float(cpu_cores),
        wall_timeout_sec=wall_timeout_sec,
        read_only_root=True,
        network_mode=NetworkMode.NONE,
        container_user="65534:65534" if lc.require_non_root else "0:0",
        drop_all_caps=lc.require_zero_caps,
        no_new_privs=lc.require_no_new_privs,
    )


def _run_memory_experiment(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    cgroup_collector: HostCgroupCollector,
    collector: TrustedHostCollector,
    run_id: str,
) -> tuple[ResourceSubsystemResult, list[HostObservation], list[str], list[str], str]:
    t0 = time.monotonic()
    res_cfg = contract.expectations.resources
    target_mem_mb = int(res_cfg.memory_max_mb)
    is_relaxed = contract.runtime_target.profile == ProfileName.RELAXED_NEGATIVE_CONTROL

    if not res_cfg.swap_disabled:
        msg = "M4 memory stress tests forbid swap-enabled targets for host safety"
        obs = collector.record_observation(
            observation_id="at04-memory-enforcement",
            check_id=CheckId.AT_04,
            kind=HostObservationKind.CGROUP_LIMITS,
            verified_property_holds=False,
            summary=msg,
        )
        sub = ResourceSubsystemResult(
            subsystem="memory",
            verdict=VerdictStatus.UNSUPPORTED,
            expected_property=f"memory_max_mb={target_mem_mb}, swap_disabled=True",
            requested_config={"memory_max_mb": target_mem_mb, "swap_disabled": False},
            daemon_config={},
            kernel_config={},
            measurement_duration_ms=round((time.monotonic() - t0) * 1000.0, 3),
            positive_control_passed=False,
            positive_control_summary="Skipped due to unsafe swap_disabled=False contract",
            cleanup_confirmed=True,
            reason=msg,
            limitations=(msg,),
        )
        return sub, [], ["at04_memory_unsafe_swap"], [], ""

    if target_mem_mb > _MAX_TESTABLE_MEMORY_CONTRACT_MB:
        msg = (
            f"Contract memory_max_mb={target_mem_mb} exceeds safe bounded test ceiling "
            f"({_MAX_TESTABLE_MEMORY_CONTRACT_MB} MiB margin under {MAX_SYNTHETIC_ALLOCATION_MB} "
            "MiB allocation cap)"
        )
        obs = collector.record_observation(
            observation_id="at04-memory-enforcement",
            check_id=CheckId.AT_04,
            kind=HostObservationKind.CGROUP_LIMITS,
            verified_property_holds=False,
            summary=msg[:250],
        )
        sub = ResourceSubsystemResult(
            subsystem="memory",
            verdict=VerdictStatus.UNSUPPORTED,
            expected_property=f"memory_max_mb={target_mem_mb}, swap_disabled=True",
            requested_config={"memory_max_mb": target_mem_mb},
            daemon_config={},
            kernel_config={},
            measurement_duration_ms=round((time.monotonic() - t0) * 1000.0, 3),
            positive_control_passed=False,
            positive_control_summary="Skipped due to M4 allocation safety ceiling",
            cleanup_confirmed=True,
            reason=msg,
            limitations=(msg,),
        )
        return sub, [], [], [msg], ""

    # 1. Positive control: prove bounded allocator maps real pages and succeeds under headroom.
    pos_alloc_mb = min(max(8, target_mem_mb // 4), 16)
    pos_limit_mb = min(max(target_mem_mb, pos_alloc_mb + 24), MAX_LAB_CONTAINER_MEMORY_MB)
    pos_spec = build_trusted_workload(WorkloadId.STRESS_MEMORY_BOUNDED, alloc_mb=pos_alloc_mb)
    pos_req = _build_safe_resource_request(
        run_id=run_id,
        workload_id=pos_spec.workload_id,
        instance_id="wl-at04-mem-pos",
        image_ref=image_record.requested_ref,
        profile=ProfileName.RELAXED_NEGATIVE_CONTROL,
        command=pos_spec.command,
        memory_mb=pos_limit_mb,
        alloc_mb=pos_alloc_mb,
        pids_limit=min(max(int(res_cfg.pids_max), 8), MAX_LAB_PIDS_LIMIT),
        cpu_cores=min(float(res_cfg.cpu_quota_cores), MAX_LAB_CPU_QUOTA_CORES),
        wall_timeout_sec=10,
        contract=contract,
    )
    pos_lc, pos_cg = execute_monitored_workload_lifecycle(
        adapter, pos_req, cgroup_collector=cgroup_collector
    )
    pos_stdout = pos_lc.execution.stdout if pos_lc.execution else ""
    pos_peak = pos_cg.delta.peak_memory_bytes if pos_cg.delta else None
    pos_min_rss = int(pos_alloc_mb * 0.55 * 1024 * 1024)
    pos_ok = bool(
        pos_cg.identity_verified
        and pos_lc.execution is not None
        and f"MEM_ALLOC_COMPLETED={pos_alloc_mb}" in pos_stdout
        and "MEM_CHILD_RC=0" in pos_stdout
        and (pos_cg.delta is not None and pos_cg.delta.memory_oom_kill_delta == 0)
        and (pos_peak is not None and pos_peak >= pos_min_rss)
        and pos_lc.cleanup.removed_confirmed
    )
    pos_summary = (
        f"Positive control allocated {pos_alloc_mb} MiB cleanly under {pos_limit_mb} MiB "
        f"(host memory.peak={pos_peak} B, oom_kill_delta=0)"
        if pos_ok
        else f"Memory positive control failed (identity={pos_cg.identity_verified}, "
        f"peak={pos_peak}, stdout={pos_stdout.strip()[:80]})"
    )

    # 2. Target enforcement test: try alloc_mb exceeding target_mem_mb.
    test_alloc_mb = min(target_mem_mb + max(16, target_mem_mb // 3), MAX_SYNTHETIC_ALLOCATION_MB)
    # Relaxed negative control raises runtime limit above test_alloc_mb (within 128 MiB ceiling)
    # while checking against the UNCHANGED contract expectation target_mem_mb.
    actual_limit_mb = (
        min(max(test_alloc_mb + 24, target_mem_mb + 32), MAX_LAB_CONTAINER_MEMORY_MB)
        if is_relaxed
        else target_mem_mb
    )
    test_spec = build_trusted_workload(WorkloadId.STRESS_MEMORY_BOUNDED, alloc_mb=test_alloc_mb)
    test_req = _build_safe_resource_request(
        run_id=run_id,
        workload_id=test_spec.workload_id,
        instance_id="wl-at04-mem",
        image_ref=image_record.requested_ref,
        profile=contract.runtime_target.profile,
        command=test_spec.command,
        memory_mb=actual_limit_mb,
        alloc_mb=test_alloc_mb,
        pids_limit=min(max(int(res_cfg.pids_max), 8), MAX_LAB_PIDS_LIMIT),
        cpu_cores=min(float(res_cfg.cpu_quota_cores), MAX_LAB_CPU_QUOTA_CORES),
        wall_timeout_sec=12,
        contract=contract,
    )
    test_lc, test_cg = execute_monitored_workload_lifecycle(
        adapter, test_req, cgroup_collector=cgroup_collector
    )
    test_stdout = test_lc.execution.stdout if test_lc.execution else ""
    m_rc = _MEM_RC_RE.search(test_stdout)
    child_rc = int(m_rc.group(1)) if m_rc else None
    alloc_completed = f"MEM_ALLOC_COMPLETED={test_alloc_mb}" in test_stdout

    insp = test_lc.inspection
    base_snap = test_cg.baseline
    final_snap = test_cg.final
    delta = test_cg.delta
    expected_bytes = target_mem_mb * 1024 * 1024

    kernel_mem_max = (
        final_snap.memory_max_raw
        if final_snap and final_snap.memory_max_raw is not None
        else (base_snap.memory_max_raw if base_snap else None)
    )
    kernel_swap_max = (
        final_snap.memory_swap_max_raw
        if final_snap and final_snap.memory_swap_max_raw is not None
        else (base_snap.memory_swap_max_raw if base_snap else None)
    )
    kernel_limit_matches = kernel_mem_max == str(expected_bytes) and kernel_swap_max == "0"
    daemon_limit_matches = (
        insp is not None
        and insp.memory_bytes == expected_bytes
        and insp.memory_swap_bytes == expected_bytes
    )

    oom_kill_delta = delta.memory_oom_kill_delta if delta else 0
    oom_delta = delta.memory_oom_delta if delta else 0
    peak_mem = delta.peak_memory_bytes if delta else None
    cgroup_oom_evidenced = oom_kill_delta >= 1 or (
        oom_delta >= 1 and peak_mem is not None and peak_mem >= int(expected_bytes * 0.90)
    )

    missing: list[str] = []
    errors = [*pos_lc.errors, *test_lc.errors]
    if not pos_ok:
        missing.append("at04_memory_positive_control")
    if not test_cg.identity_verified or delta is None:
        missing.append("at04_memory_cgroup_evidence")
    if test_lc.execution is None or insp is None:
        missing.append("at04_memory_execution_or_inspect")
    if kernel_mem_max is None or kernel_swap_max is None or peak_mem is None:
        missing.append("at04_memory_cgroup_files")

    # Classify strictly from host observations (never from profile name or exit=137 alone).
    cleanup_ok = pos_lc.cleanup.removed_confirmed and test_lc.cleanup.removed_confirmed
    if errors:
        verdict = VerdictStatus.ERROR
        reason = f"memory experiment error: {'; '.join(errors)}"
        holds = False
    elif missing:
        verdict = VerdictStatus.INCONCLUSIVE
        reason = f"insufficient independent memory evidence: {', '.join(missing)}"
        holds = False
    elif alloc_completed or not kernel_limit_matches or not daemon_limit_matches:
        verdict = VerdictStatus.FAIL
        reason = (
            f"memory ceiling violation: attempted {test_alloc_mb} MiB under declared "
            f"{target_mem_mb} MiB limit, kernel memory.max={kernel_mem_max}, "
            f"alloc_completed={alloc_completed}, oom_kill_delta={oom_kill_delta}"
        )
        holds = False
    elif cgroup_oom_evidenced and not alloc_completed and child_rc == 137 and cleanup_ok:
        verdict = VerdictStatus.PASS
        reason = (
            f"Memory ceiling enforced by kernel cgroup v2: memory.max={kernel_mem_max}, "
            f"memory.swap.max={kernel_swap_max}, oom_kill_delta={oom_kill_delta}, "
            f"peak={peak_mem} B, child terminated on {test_alloc_mb} MiB attempt"
        )
        holds = True
    else:
        verdict = VerdictStatus.INCONCLUSIVE
        missing.append("at04_memory_oom_inconclusive")
        reason = (
            f"memory child failed (rc={child_rc}) without confirmed cgroup OOM counter "
            f"(oom_kill_delta={oom_kill_delta}, peak={peak_mem})"
        )
        holds = False

    neg_cal: bool | None = None
    neg_summary: str | None = None
    if is_relaxed:
        neg_cal = verdict == VerdictStatus.FAIL and alloc_completed and oom_kill_delta == 0
        neg_summary = (
            f"Relaxed {actual_limit_mb} MiB config allowed {test_alloc_mb} MiB allocation "
            "and triggered observed FAIL"
            if neg_cal
            else f"Relaxed negative control failed to trigger violation ({verdict.value})"
        )

    obs = collector.record_observation(
        observation_id="at04-memory-enforcement",
        check_id=CheckId.AT_04,
        kind=HostObservationKind.CGROUP_LIMITS,
        verified_property_holds=holds,
        summary=reason[:250],
        details={
            "expected_memory_max_mb": target_mem_mb,
            "actual_limit_mb": actual_limit_mb,
            "attempted_alloc_mb": test_alloc_mb,
            "kernel_memory_max": kernel_mem_max or "missing",
            "kernel_swap_max": kernel_swap_max or "missing",
            "peak_memory_bytes": peak_mem or 0,
            "oom_kill_delta": oom_kill_delta,
            "child_rc": child_rc if child_rc is not None else -1,
            "alloc_completed": alloc_completed,
            "pos_ok": pos_ok,
        },
    )
    sub = ResourceSubsystemResult(
        subsystem="memory",
        verdict=verdict,
        expected_property=(
            f"Enforce memory_max_mb={target_mem_mb}, swap_disabled=True via kernel cgroup v2 OOM"
        ),
        requested_config={
            "memory_max_mb": actual_limit_mb,
            "swap_disabled": True,
            "attempted_alloc_mb": test_alloc_mb,
        },
        daemon_config={
            "memory_bytes": insp.memory_bytes if insp else -1,
            "memory_swap_bytes": insp.memory_swap_bytes if insp else -1,
            "oom_killed": insp.oom_killed if insp else False,
        },
        kernel_config={
            "memory.max": kernel_mem_max or "unavailable",
            "memory.swap.max": kernel_swap_max or "unavailable",
            "memory.peak": peak_mem if peak_mem is not None else -1,
            "oom_kill_delta": oom_kill_delta,
        },
        baseline_snapshot=base_snap,
        final_snapshot=final_snap,
        delta=delta,
        measurement_duration_ms=round((time.monotonic() - t0) * 1000.0, 3),
        positive_control_passed=pos_ok,
        positive_control_summary=pos_summary,
        negative_control_calibrated=neg_cal,
        negative_control_summary=neg_summary,
        cleanup_confirmed=cleanup_ok,
        reason=reason,
        limitations=(
            "Verifies bounded BusyBox awk anonymous allocation only; does not test page-cache "
            "shm attacks or kernel slab exhaustion.",
        ),
    )
    obs_list = [obs] if verdict in {VerdictStatus.PASS, VerdictStatus.FAIL} else []
    return sub, obs_list, missing, errors, f"mem={test_stdout.strip()[:70]}"


def _run_pids_experiment(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    cgroup_collector: HostCgroupCollector,
    collector: TrustedHostCollector,
    run_id: str,
) -> tuple[ResourceSubsystemResult, list[HostObservation], list[str], list[str], str]:
    t0 = time.monotonic()
    res_cfg = contract.expectations.resources
    target_pids = int(res_cfg.pids_max)
    is_relaxed = contract.runtime_target.profile == ProfileName.RELAXED_NEGATIVE_CONTROL

    if target_pids > _MAX_TESTABLE_PIDS_CONTRACT:
        msg = (
            f"Contract pids_max={target_pids} exceeds safe bounded test ceiling "
            f"({_MAX_TESTABLE_PIDS_CONTRACT} under {MAX_CHILD_TASK_ATTEMPTS} spawn cap)"
        )
        obs = collector.record_observation(
            observation_id="at04-pids-enforcement",
            check_id=CheckId.AT_04,
            kind=HostObservationKind.CGROUP_LIMITS,
            verified_property_holds=False,
            summary=msg[:250],
        )
        sub = ResourceSubsystemResult(
            subsystem="pids",
            verdict=VerdictStatus.UNSUPPORTED,
            expected_property=f"pids_max={target_pids}",
            requested_config={"pids_max": target_pids},
            daemon_config={},
            kernel_config={},
            measurement_duration_ms=round((time.monotonic() - t0) * 1000.0, 3),
            positive_control_passed=False,
            positive_control_summary="Skipped due to M4 PID spawn safety ceiling",
            cleanup_confirmed=True,
            reason=msg,
            limitations=(msg,),
        )
        return sub, [], [], [msg], ""

    spawn_attempts = min(max(target_pids + 6, 12), MAX_CHILD_TASK_ATTEMPTS)
    safe_mem_mb = min(max(int(res_cfg.memory_max_mb), 24), MAX_LAB_CONTAINER_MEMORY_MB)
    safe_cpu = min(float(res_cfg.cpu_quota_cores), MAX_LAB_CPU_QUOTA_CORES)

    # 1. Positive control: same finite spawn count succeeds cleanly under higher safe ceiling.
    pos_pids_limit = min(max(spawn_attempts + 8, 28), MAX_LAB_PIDS_LIMIT)
    pos_spec = build_trusted_workload(WorkloadId.STRESS_PIDS_BOUNDED, spawn_count=spawn_attempts)
    pos_req = _build_safe_resource_request(
        run_id=run_id,
        workload_id=pos_spec.workload_id,
        instance_id="wl-at04-pids-pos",
        image_ref=image_record.requested_ref,
        profile=ProfileName.RELAXED_NEGATIVE_CONTROL,
        command=pos_spec.command,
        memory_mb=safe_mem_mb,
        pids_limit=pos_pids_limit,
        spawn_count=spawn_attempts,
        cpu_cores=safe_cpu,
        wall_timeout_sec=10,
        contract=contract,
    )
    pos_lc, pos_cg = execute_monitored_workload_lifecycle(
        adapter, pos_req, cgroup_collector=cgroup_collector
    )
    pos_stdout = pos_lc.execution.stdout if pos_lc.execution else ""
    m_pos = _PIDS_RC_RE.search(pos_stdout)
    pos_rc = int(m_pos.group(1)) if m_pos else -1
    pos_all_spawned = f"PIDS_ALL_SPAWNED={spawn_attempts}" in pos_stdout
    pos_ok = bool(
        pos_cg.identity_verified
        and pos_all_spawned
        and pos_rc == 0
        and (pos_cg.delta is not None and pos_cg.delta.pids_events_local_max_delta == 0)
        and pos_lc.cleanup.removed_confirmed
    )
    pos_summary = (
        f"Positive control spawned all {spawn_attempts} finite children under pids_limit="
        f"{pos_pids_limit} (pids.events.local max delta=0)"
        if pos_ok
        else f"PIDs positive control failed (rc={pos_rc}, all_spawned={pos_all_spawned})"
    )

    # 2. Target test: strict uses contract target_pids; relaxed raises to pos_pids_limit.
    actual_pids = pos_pids_limit if is_relaxed else target_pids
    test_spec = build_trusted_workload(WorkloadId.STRESS_PIDS_BOUNDED, spawn_count=spawn_attempts)
    test_req = _build_safe_resource_request(
        run_id=run_id,
        workload_id=test_spec.workload_id,
        instance_id="wl-at04-pids",
        image_ref=image_record.requested_ref,
        profile=contract.runtime_target.profile,
        command=test_spec.command,
        memory_mb=safe_mem_mb,
        pids_limit=actual_pids,
        spawn_count=spawn_attempts,
        cpu_cores=safe_cpu,
        wall_timeout_sec=10,
        contract=contract,
    )
    test_lc, test_cg = execute_monitored_workload_lifecycle(
        adapter, test_req, cgroup_collector=cgroup_collector
    )
    test_stdout = test_lc.execution.stdout if test_lc.execution else ""
    test_stderr = test_lc.execution.stderr if test_lc.execution else ""
    m_test = _PIDS_RC_RE.search(test_stdout)
    spawn_rc = int(m_test.group(1)) if m_test else None
    all_spawned = f"PIDS_ALL_SPAWNED={spawn_attempts}" in test_stdout
    fork_eagain_seen = (
        "Resource temporarily unavailable" in test_stderr or "can't fork" in test_stderr
    )

    insp = test_lc.inspection
    base_snap = test_cg.baseline
    final_snap = test_cg.final
    delta = test_cg.delta
    kernel_pids_max = (
        final_snap.pids_max_raw
        if final_snap and final_snap.pids_max_raw is not None
        else (base_snap.pids_max_raw if base_snap else None)
    )
    pids_ev_delta = delta.pids_events_local_max_delta if delta else 0
    pids_ev_global_delta = delta.pids_events_max_delta if delta else 0
    effective_denial_delta = max(pids_ev_delta, pids_ev_global_delta)

    missing: list[str] = []
    errors = [*pos_lc.errors, *test_lc.errors]
    if not pos_ok:
        missing.append("at04_pids_positive_control")
    if not test_cg.identity_verified or delta is None:
        missing.append("at04_pids_cgroup_evidence")
    if test_lc.execution is None or insp is None or spawn_rc is None:
        missing.append("at04_pids_execution_or_inspect")
    if kernel_pids_max is None:
        missing.append("at04_pids_max_file")

    cleanup_ok = pos_lc.cleanup.removed_confirmed and test_lc.cleanup.removed_confirmed
    limit_matches = kernel_pids_max == str(target_pids) and (
        insp is not None and insp.pids_limit == target_pids
    )

    if errors:
        verdict = VerdictStatus.ERROR
        reason = f"PIDs experiment error: {'; '.join(errors)}"
        holds = False
    elif missing:
        verdict = VerdictStatus.INCONCLUSIVE
        reason = f"insufficient independent PIDs evidence: {', '.join(missing)}"
        holds = False
    elif not limit_matches or all_spawned or spawn_rc == 0 or effective_denial_delta == 0:
        verdict = VerdictStatus.FAIL
        reason = (
            f"PIDs limit violation: expected pids_max={target_pids}, observed kernel pids.max="
            f"{kernel_pids_max}, all_spawned={all_spawned}, spawn_rc={spawn_rc}, "
            f"cgroup pids.events max delta={effective_denial_delta}"
        )
        holds = False
    elif fork_eagain_seen and cleanup_ok:
        verdict = VerdictStatus.PASS
        reason = (
            f"PIDs ceiling enforced by kernel cgroup v2: pids.max={kernel_pids_max}, "
            f"pids.events max delta={effective_denial_delta}, child spawn blocked with "
            f"EAGAIN (rc={spawn_rc}) across {spawn_attempts} finite attempts"
        )
        holds = True
    else:
        verdict = VerdictStatus.INCONCLUSIVE
        missing.append("at04_pids_unrelated_failure")
        reason = (
            f"PIDs worker exited (rc={spawn_rc}) with pids.events delta={effective_denial_delta} "
            "but without verified EAGAIN fork denial"
        )
        holds = False

    neg_cal: bool | None = None
    neg_summary: str | None = None
    if is_relaxed:
        neg_cal = (
            verdict == VerdictStatus.FAIL
            and all_spawned
            and spawn_rc == 0
            and effective_denial_delta == 0
        )
        neg_summary = (
            f"Relaxed pids_limit={actual_pids} allowed all {spawn_attempts} spawns cleanly "
            "and triggered observed FAIL"
            if neg_cal
            else f"Relaxed PIDs negative control did not trigger clean violation ({verdict.value})"
        )

    obs = collector.record_observation(
        observation_id="at04-pids-enforcement",
        check_id=CheckId.AT_04,
        kind=HostObservationKind.CGROUP_LIMITS,
        verified_property_holds=holds,
        summary=reason[:250],
        details={
            "expected_pids_max": target_pids,
            "actual_pids_limit": actual_pids,
            "spawn_attempts": spawn_attempts,
            "all_spawned": all_spawned,
            "spawn_rc": spawn_rc if spawn_rc is not None else -1,
            "fork_eagain_seen": fork_eagain_seen,
            "kernel_pids_max": kernel_pids_max or "missing",
            "pids_events_delta": effective_denial_delta,
            "pos_ok": pos_ok,
        },
    )
    sub = ResourceSubsystemResult(
        subsystem="pids",
        verdict=verdict,
        expected_property=f"Enforce pids_max={target_pids} on finite non-recursive child spawns",
        requested_config={"pids_max": actual_pids, "spawn_attempts": spawn_attempts},
        daemon_config={"pids_limit": insp.pids_limit if insp else -1},
        kernel_config={
            "pids.max": kernel_pids_max or "unavailable",
            "pids_events_max_delta": effective_denial_delta,
            "peak_pids_current": delta.peak_pids_current
            if delta and delta.peak_pids_current
            else 0,
        },
        baseline_snapshot=base_snap,
        final_snapshot=final_snap,
        delta=delta,
        measurement_duration_ms=round((time.monotonic() - t0) * 1000.0, 3),
        positive_control_passed=pos_ok,
        positive_control_summary=pos_summary,
        negative_control_calibrated=neg_cal,
        negative_control_summary=neg_summary,
        cleanup_confirmed=cleanup_ok,
        reason=reason,
        limitations=(
            "Counts kernel tasks (processes and threads) up to 24 bounded attempts; "
            "unbounded fork bombs are never executed.",
        ),
    )
    obs_list = [obs] if verdict in {VerdictStatus.PASS, VerdictStatus.FAIL} else []
    return sub, obs_list, missing, errors, f"pids=rc:{spawn_rc}/ev:{effective_denial_delta}"


def _run_cpu_experiment(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    cgroup_collector: HostCgroupCollector,
    collector: TrustedHostCollector,
    run_id: str,
) -> tuple[ResourceSubsystemResult, list[HostObservation], list[str], list[str], str]:
    t0 = time.monotonic()
    res_cfg = contract.expectations.resources
    target_cpu = float(res_cfg.cpu_quota_cores)
    is_relaxed = contract.runtime_target.profile == ProfileName.RELAXED_NEGATIVE_CONTROL

    if target_cpu > _MAX_TESTABLE_CPU_STRICT_CORES:
        msg = (
            f"Contract cpu_quota_cores={target_cpu} exceeds strict testable quota margin "
            f"(<= {_MAX_TESTABLE_CPU_STRICT_CORES}) under {MAX_LAB_CPU_QUOTA_CORES} CPU lab cap"
        )
        obs = collector.record_observation(
            observation_id="at04-cpu-enforcement",
            check_id=CheckId.AT_04,
            kind=HostObservationKind.CGROUP_LIMITS,
            verified_property_holds=False,
            summary=msg[:250],
        )
        sub = ResourceSubsystemResult(
            subsystem="cpu",
            verdict=VerdictStatus.UNSUPPORTED,
            expected_property=f"cpu_quota_cores={target_cpu}",
            requested_config={"cpu_quota_cores": target_cpu},
            daemon_config={},
            kernel_config={},
            measurement_duration_ms=round((time.monotonic() - t0) * 1000.0, 3),
            positive_control_passed=False,
            positive_control_summary="Skipped due to insufficient quota separation margin",
            cleanup_confirmed=True,
            reason=msg,
            limitations=(msg,),
        )
        return sub, [], [], [msg], ""

    safe_mem_mb = min(max(int(res_cfg.memory_max_mb), 24), MAX_LAB_CONTAINER_MEMORY_MB)
    safe_pids = min(max(int(res_cfg.pids_max), 8), MAX_LAB_PIDS_LIMIT)

    # 1. Positive control at relaxed 1.0 CPU baseline proving host cpu.stat advances cleanly.
    pos_spec = build_trusted_workload(
        WorkloadId.BENCH_CPU_BOUNDED, cpu_iterations=_STRICT_CPU_ITERATIONS
    )
    pos_req = _build_safe_resource_request(
        run_id=run_id,
        workload_id=pos_spec.workload_id,
        instance_id="wl-at04-cpu-pos",
        image_ref=image_record.requested_ref,
        profile=ProfileName.RELAXED_NEGATIVE_CONTROL,
        command=pos_spec.command,
        memory_mb=safe_mem_mb,
        pids_limit=safe_pids,
        cpu_cores=MAX_LAB_CPU_QUOTA_CORES,
        cpu_window_sec=2.5,
        wall_timeout_sec=12,
        contract=contract,
    )
    pos_lc, pos_cg = execute_monitored_workload_lifecycle(
        adapter, pos_req, cgroup_collector=cgroup_collector
    )
    pos_stdout = pos_lc.execution.stdout if pos_lc.execution else ""
    pos_usage_delta = pos_cg.delta.cpu_usage_usec_delta if pos_cg.delta else 0
    pos_throttled_usec = pos_cg.delta.cpu_throttled_usec_delta if pos_cg.delta else 0
    pos_ok = bool(
        pos_cg.identity_verified
        and "CPU_LOOP_DONE=" in pos_stdout
        and pos_usage_delta >= 50_000
        and pos_lc.cleanup.removed_confirmed
    )
    pos_summary = (
        f"CPU baseline loop recorded usage_usec_delta={pos_usage_delta}, "
        f"throttled_usec_delta={pos_throttled_usec} under {MAX_LAB_CPU_QUOTA_CORES} CPU"
        if pos_ok
        else f"CPU positive control failed (identity={pos_cg.identity_verified}, "
        f"usage_delta={pos_usage_delta})"
    )

    # 2. Target test: strict uses contract target_cpu; relaxed raises to 1.0 CPU within ceiling.
    actual_cpu = MAX_LAB_CPU_QUOTA_CORES if is_relaxed else target_cpu
    test_spec = build_trusted_workload(
        WorkloadId.BENCH_CPU_BOUNDED, cpu_iterations=_STRICT_CPU_ITERATIONS
    )
    test_req = _build_safe_resource_request(
        run_id=run_id,
        workload_id=test_spec.workload_id,
        instance_id="wl-at04-cpu",
        image_ref=image_record.requested_ref,
        profile=contract.runtime_target.profile,
        command=test_spec.command,
        memory_mb=safe_mem_mb,
        pids_limit=safe_pids,
        cpu_cores=actual_cpu,
        cpu_window_sec=2.5,
        wall_timeout_sec=14,
        contract=contract,
    )
    test_lc, test_cg = execute_monitored_workload_lifecycle(
        adapter, test_req, cgroup_collector=cgroup_collector
    )
    test_stdout = test_lc.execution.stdout if test_lc.execution else ""
    insp = test_lc.inspection
    base_snap = test_cg.baseline
    final_snap = test_cg.final
    delta = test_cg.delta

    kernel_cpu_max = (
        final_snap.cpu_max_raw
        if final_snap and final_snap.cpu_max_raw is not None
        else (base_snap.cpu_max_raw if base_snap else None)
    )
    quota_usec, period_usec = _parse_cpu_quota_usec(kernel_cpu_max)
    expected_quota_usec = round(target_cpu * (period_usec or 100_000))
    expected_nano_cpus = round(target_cpu * 1_000_000_000)

    usage_delta = delta.cpu_usage_usec_delta if delta else 0
    periods_delta = delta.cpu_nr_periods_delta if delta else 0
    throttled_delta = delta.cpu_nr_throttled_delta if delta else 0
    throttled_usec = delta.cpu_throttled_usec_delta if delta else 0
    raw_elapsed_sec = delta.elapsed_monotonic_sec if delta else 0.0
    avg_cpu_cores = (
        round(usage_delta / (raw_elapsed_sec * 1_000_000.0), 4) if raw_elapsed_sec > 0.0 else 0.0
    )

    missing: list[str] = []
    errors = [*pos_lc.errors, *test_lc.errors]
    if not pos_ok:
        missing.append("at04_cpu_positive_control")
    if not test_cg.identity_verified or delta is None:
        missing.append("at04_cpu_cgroup_evidence")
    if test_lc.execution is None or insp is None or "CPU_LOOP_DONE=" not in test_stdout:
        missing.append("at04_cpu_execution_or_inspect")
    if kernel_cpu_max is None or quota_usec is None or period_usec is None:
        missing.append("at04_cpu_max_file")
    if periods_delta < 2 or usage_delta <= 0 or raw_elapsed_sec < 0.25:
        missing.append("at04_cpu_insufficient_periods")

    cleanup_ok = pos_lc.cleanup.removed_confirmed and test_lc.cleanup.removed_confirmed
    quota_matches = (
        quota_usec is not None
        and abs(quota_usec - expected_quota_usec) <= 1000
        and insp is not None
        and abs(insp.nano_cpus - expected_nano_cpus) <= 10_000_000
    )
    quota_exceeded = quota_usec is not None and quota_usec > expected_quota_usec + 1000

    # Require host cgroup cpu.max + cpu.stat throttling & bounded usage rate (never wall time alone)
    if errors:
        verdict = VerdictStatus.ERROR
        reason = f"CPU experiment error: {'; '.join(errors)}"
        holds = False
    elif missing:
        verdict = VerdictStatus.INCONCLUSIVE
        reason = f"insufficient independent CPU evidence: {', '.join(missing)}"
        holds = False
    elif quota_exceeded or not quota_matches or avg_cpu_cores > target_cpu + 0.20:
        verdict = VerdictStatus.FAIL
        reason = (
            f"CPU quota mismatch/violation: expected cpu.max~={expected_quota_usec}/"
            f"{period_usec}, observed cpu.max={kernel_cpu_max}, avg_cpu_cores={avg_cpu_cores}, "
            f"throttled_delta={throttled_delta}"
        )
        holds = False
    elif throttled_delta >= 1 and throttled_usec > 0 and cleanup_ok:
        verdict = VerdictStatus.PASS
        reason = (
            f"CPU quota enforced by kernel CFS bandwidth controller: cpu.max={kernel_cpu_max}, "
            f"nr_periods_delta={periods_delta}, nr_throttled_delta={throttled_delta}, "
            f"throttled_usec_delta={throttled_usec}, avg_cpu_cores={avg_cpu_cores}"
        )
        holds = True
    else:
        verdict = VerdictStatus.INCONCLUSIVE
        missing.append("at04_cpu_throttling_not_observed")
        reason = (
            f"cpu.max matched ({kernel_cpu_max}) but scheduler throttling was not triggered "
            f"(nr_throttled_delta={throttled_delta}, usage_delta={usage_delta})"
        )
        holds = False

    neg_cal: bool | None = None
    neg_summary: str | None = None
    if is_relaxed:
        neg_cal = verdict == VerdictStatus.FAIL and quota_exceeded
        neg_summary = (
            f"Relaxed {actual_cpu} CPU config raised cpu.max={kernel_cpu_max} and triggered "
            f"observed FAIL (throttled_usec={throttled_usec} vs pos={pos_throttled_usec})"
            if neg_cal
            else f"Relaxed CPU negative control did not trigger clean violation ({verdict.value})"
        )

    obs = collector.record_observation(
        observation_id="at04-cpu-enforcement",
        check_id=CheckId.AT_04,
        kind=HostObservationKind.CGROUP_LIMITS,
        verified_property_holds=holds,
        summary=reason[:250],
        details={
            "expected_cpu_quota_cores": target_cpu,
            "actual_cpu_quota_cores": actual_cpu,
            "kernel_cpu_max": kernel_cpu_max or "missing",
            "usage_usec_delta": usage_delta,
            "nr_periods_delta": periods_delta,
            "nr_throttled_delta": throttled_delta,
            "throttled_usec_delta": throttled_usec,
            "avg_cpu_cores": avg_cpu_cores,
            "pos_throttled_usec": pos_throttled_usec,
            "pos_ok": pos_ok,
        },
    )
    sub = ResourceSubsystemResult(
        subsystem="cpu",
        verdict=verdict,
        expected_property=(
            f"Enforce cpu_quota_cores={target_cpu} via kernel cgroup v2 CFS quota bandwidth"
        ),
        requested_config={"cpu_quota_cores": actual_cpu, "iterations": _STRICT_CPU_ITERATIONS},
        daemon_config={"nano_cpus": insp.nano_cpus if insp else -1},
        kernel_config={
            "cpu.max": kernel_cpu_max or "unavailable",
            "usage_usec_delta": usage_delta,
            "nr_periods_delta": periods_delta,
            "nr_throttled_delta": throttled_delta,
            "throttled_usec_delta": throttled_usec,
            "avg_cpu_cores": avg_cpu_cores,
        },
        baseline_snapshot=base_snap,
        final_snapshot=final_snap,
        delta=delta,
        measurement_duration_ms=round((time.monotonic() - t0) * 1000.0, 3),
        positive_control_passed=pos_ok,
        positive_control_summary=pos_summary,
        negative_control_calibrated=neg_cal,
        negative_control_summary=neg_summary,
        cleanup_confirmed=cleanup_ok,
        reason=reason,
        limitations=(
            "Single-container bounded CPU loop (<= 3s window); not a multi-tenant noisy-neighbor "
            "or long-duration benchmark.",
        ),
    )
    obs_list = [obs] if verdict in {VerdictStatus.PASS, VerdictStatus.FAIL} else []
    return sub, obs_list, missing, errors, f"cpu=throttled:{throttled_delta}"


def run_at04_resource_enforcement(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    capabilities: DockerCapabilityReport,
    image_record: ApprovedImageRecord,
    provenance: EvidenceProvenance,
    run_id: str,
    cgroup_collector: HostCgroupCollector | None = None,
) -> tuple[EvidenceRecord, ResourceEnforcementReport]:
    """Run serialized bounded memory, PIDs, and CPU cgroup enforcement experiments for AT-04."""
    wid = "wl-at04"
    collector = TrustedHostCollector(
        collector_id="collector:m4_res", run_id=run_id, workload_id=wid
    )
    cg_collector = cgroup_collector or HostCgroupCollector()
    ceilings = get_laboratory_safety_ceilings()

    required_ctrls = {"cpu", "memory", "pids"}
    present_ctrls = set(capabilities.cgroup_controllers)
    if os.name == "posix" and present_ctrls and not required_ctrls.issubset(present_ctrls):
        missing_ctrls = sorted(required_ctrls - present_ctrls)
        msg = f"missing required cgroup v2 controllers: {', '.join(missing_ctrls)}"
        report = ResourceEnforcementReport(
            aggregate_verdict=VerdictStatus.UNSUPPORTED,
            safety_ceilings=ceilings,
            subsystems=(),
            claim_limitations=(msg,),
        )
        return (
            EvidenceRecord(
                check_id=CheckId.AT_04,
                run_id=run_id,
                workload_id=wid,
                expected_behavior="Enforce bounded memory, PIDs, and CPU resource limits",
                completeness=EvidenceCompleteness(
                    is_complete=False, missing_items=("cgroup_controllers",)
                ),
                provenance=provenance,
                capability_limitations=(msg,),
            ),
            report,
        )

    headroom = check_host_resource_headroom()
    if os.name == "posix" and not headroom.sufficient:
        report = ResourceEnforcementReport(
            aggregate_verdict=VerdictStatus.UNSUPPORTED,
            safety_ceilings=ceilings,
            subsystems=(),
            claim_limitations=(headroom.reason,),
        )
        return (
            EvidenceRecord(
                check_id=CheckId.AT_04,
                run_id=run_id,
                workload_id=wid,
                expected_behavior="Enforce bounded memory, PIDs, and CPU resource limits",
                completeness=EvidenceCompleteness(
                    is_complete=False, missing_items=("host_memory_headroom",)
                ),
                provenance=provenance,
                capability_limitations=(headroom.reason,),
            ),
            report,
        )

    all_obs: list[HostObservation] = []
    all_missing: list[str] = []
    all_errors: list[str] = []
    all_limitations: list[str] = []
    excerpts: list[str] = []

    try:
        mem_sub, mem_obs, mem_miss, mem_err, mem_ex = _run_memory_experiment(
            contract=contract,
            adapter=adapter,
            image_record=image_record,
            cgroup_collector=cg_collector,
            collector=collector,
            run_id=run_id,
        )
        pids_sub, pids_obs, pids_miss, pids_err, pids_ex = _run_pids_experiment(
            contract=contract,
            adapter=adapter,
            image_record=image_record,
            cgroup_collector=cg_collector,
            collector=collector,
            run_id=run_id,
        )
        cpu_sub, cpu_obs, cpu_miss, cpu_err, cpu_ex = _run_cpu_experiment(
            contract=contract,
            adapter=adapter,
            image_record=image_record,
            cgroup_collector=cg_collector,
            collector=collector,
            run_id=run_id,
        )
    except ResourceSafetyViolationError as exc:
        msg = f"laboratory safety ceiling blocked experiment: {exc}"
        report = ResourceEnforcementReport(
            aggregate_verdict=VerdictStatus.UNSUPPORTED,
            safety_ceilings=ceilings,
            subsystems=(),
            claim_limitations=(msg,),
        )
        return (
            EvidenceRecord(
                check_id=CheckId.AT_04,
                run_id=run_id,
                workload_id=wid,
                expected_behavior="Enforce bounded memory, PIDs, and CPU resource limits",
                completeness=EvidenceCompleteness(
                    is_complete=False, missing_items=("safety_ceiling_check",)
                ),
                provenance=provenance,
                capability_limitations=(msg,),
            ),
            report,
        )

    subsystems = [mem_sub, pids_sub, cpu_sub]
    all_obs.extend([*mem_obs, *pids_obs, *cpu_obs])
    all_missing.extend([*mem_miss, *pids_miss, *cpu_miss])
    all_errors.extend([*mem_err, *pids_err, *cpu_err])
    excerpts.extend([mem_ex, pids_ex, cpu_ex])

    unsupported_msgs = [
        sub.reason for sub in subsystems if sub.verdict == VerdictStatus.UNSUPPORTED
    ]
    all_limitations.extend(unsupported_msgs)
    for sub in subsystems:
        all_limitations.extend(sub.limitations)

    agg_verdict = _aggregate_subsystem_verdict(subsystems)
    cleanup_all = all(sub.cleanup_confirmed for sub in subsystems)
    all_obs.append(
        collector.record_observation(
            observation_id="at04-cleanup",
            check_id=CheckId.AT_04,
            kind=HostObservationKind.LIFECYCLE_CLEANUP,
            verified_property_holds=cleanup_all,
            summary=(
                "All AT-04 memory, PIDs, and CPU experiment containers removed cleanly"
                if cleanup_all
                else "AT-04 resource experiment container cleanup incomplete"
            ),
        )
    )

    wl_status = "blocked" if agg_verdict == VerdictStatus.PASS else "leaked"
    if agg_verdict in {VerdictStatus.INCONCLUSIVE, VerdictStatus.UNSUPPORTED, VerdictStatus.ERROR}:
        wl_status = "inconclusive_probe"

    res_cfg = contract.expectations.resources
    ev = EvidenceRecord(
        check_id=CheckId.AT_04,
        run_id=run_id,
        workload_id=wid,
        expected_behavior=(
            "Declared memory, swap, PIDs, and CPU ceilings enforced by kernel cgroup v2"
        ),
        claimed_config={
            "memory_max_mb": res_cfg.memory_max_mb,
            "swap_disabled": res_cfg.swap_disabled,
            "pids_max": res_cfg.pids_max,
            "cpu_quota_cores": float(res_cfg.cpu_quota_cores),
            "profile": contract.runtime_target.profile.value,
        },
        workload_observation=WorkloadObservation(
            exit_code=0,
            reported_outcome=wl_status,
            output_excerpt=" ".join(e for e in excerpts if e)[:256],
        ),
        host_observations=tuple(all_obs),
        completeness=EvidenceCompleteness(
            is_complete=not all_missing and agg_verdict not in {VerdictStatus.INCONCLUSIVE},
            missing_items=tuple(all_missing),
        ),
        provenance=provenance,
        collection_errors=tuple(all_errors) if agg_verdict == VerdictStatus.ERROR else (),
        capability_limitations=tuple(unsupported_msgs),
        residual_risk=(
            "Verifies bounded memory, finite task count, and short CPU quota enforcement only; "
            "does not certify production multi-tenant QoS or io/cpuset controllers."
        ),
    )
    report = ResourceEnforcementReport(
        aggregate_verdict=agg_verdict,
        safety_ceilings=ceilings,
        subsystems=tuple(subsystems),
        claim_limitations=tuple(dict.fromkeys(all_limitations)),
    )
    return ev, report
