"""Independent host-side Linux cgroup v2 evidence collector for owned containers."""

from __future__ import annotations

import os
import stat
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr

from agentcontain.runtime.base import (
    LifecycleTransitionError,
    RuntimeInspection,
    RuntimeLifecycleRecord,
    RuntimeOperationError,
    TrackedWorkload,
    UnsafeRuntimeConfigError,
    WorkloadExecutionOutcome,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
)
from agentcontain.runtime.docker import DockerAdapter

DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup")
DEFAULT_PROC_ROOT = Path("/proc")
MAX_CGROUP_READ_BYTES = 8192

ALLOWED_CGROUP_FILES: frozenset[str] = frozenset(
    {
        "memory.current",
        "memory.max",
        "memory.events.local",
        "memory.peak",
        "memory.swap.current",
        "memory.swap.max",
        "pids.current",
        "pids.max",
        "pids.events",
        "pids.events.local",
        "cpu.max",
        "cpu.stat",
    }
)


class CgroupIdentityError(RuntimeError):
    """Raised when host PID -> cgroup directory verification fails safety/ownership checks."""


class MemoryEventsCounters(BaseModel):
    """Parsed cgroup v2 memory.events.local counters."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    low: StrictInt = 0
    high: StrictInt = 0
    max_events: StrictInt = 0
    oom: StrictInt = 0
    oom_kill: StrictInt = 0
    oom_group_kill: StrictInt = 0


class CpuStatCounters(BaseModel):
    """Parsed cgroup v2 cpu.stat counters."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    usage_usec: StrictInt = 0
    user_usec: StrictInt = 0
    system_usec: StrictInt = 0
    nr_periods: StrictInt = 0
    nr_throttled: StrictInt = 0
    throttled_usec: StrictInt = 0


class CgroupSnapshot(BaseModel):
    """Point-in-time host-side cgroup v2 observation snapshot for an owned container."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    captured_at_monotonic: StrictFloat
    cgroup_rel_path: StrictStr
    host_pid: StrictInt
    memory_current_bytes: StrictInt | None = None
    memory_peak_bytes: StrictInt | None = None
    memory_max_raw: StrictStr | None = None
    memory_swap_current_bytes: StrictInt | None = None
    memory_swap_max_raw: StrictStr | None = None
    memory_events_local: MemoryEventsCounters | None = None
    pids_current: StrictInt | None = None
    pids_max_raw: StrictStr | None = None
    pids_events_max: StrictInt | None = None
    pids_events_local_max: StrictInt | None = None
    cpu_max_raw: StrictStr | None = None
    cpu_stat: CpuStatCounters | None = None
    readable_files: tuple[StrictStr, ...] = Field(default_factory=tuple)
    unavailable_files: tuple[StrictStr, ...] = Field(default_factory=tuple)


class CgroupDelta(BaseModel):
    """Computed cgroup counter deltas across baseline, peak polls, and final snapshot."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    sample_count: StrictInt
    elapsed_monotonic_sec: StrictFloat
    peak_memory_bytes: StrictInt | None = None
    memory_peak_delta_bytes: StrictInt | None = None
    memory_max_events_delta: StrictInt = 0
    memory_oom_delta: StrictInt = 0
    memory_oom_kill_delta: StrictInt = 0
    peak_pids_current: StrictInt | None = None
    pids_events_max_delta: StrictInt = 0
    pids_events_local_max_delta: StrictInt = 0
    cpu_usage_usec_delta: StrictInt = 0
    cpu_nr_periods_delta: StrictInt = 0
    cpu_nr_throttled_delta: StrictInt = 0
    cpu_throttled_usec_delta: StrictInt = 0


class CgroupMonitoringResult(BaseModel):
    """Complete verified host cgroup monitoring output for one workload run."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    identity_verified: StrictBool
    host_pid: StrictInt | None = None
    cgroup_rel_path: StrictStr | None = None
    baseline: CgroupSnapshot | None = None
    final: CgroupSnapshot | None = None
    delta: CgroupDelta | None = None
    scope_vanished: StrictBool = False
    errors: tuple[StrictStr, ...] = Field(default_factory=tuple)


def _read_regular_nofollow(path: Path, max_bytes: int = MAX_CGROUP_READ_BYTES) -> str:
    """Read a regular kernel sysfs/proc file safely using O_NOFOLLOW."""
    if path.is_symlink():
        raise OSError(f"unexpected symlink at {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"not a regular file: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 4096)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise OSError(f"file exceeds max {max_bytes} bytes: {path}")
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8", errors="replace").strip()
    finally:
        os.close(fd)


def parse_kv_counters(raw: str) -> dict[str, int]:
    """Parse space-separated 'key value' cgroup v2 stat/event lines cleanly."""
    parsed: dict[str, int] = {}
    for line in raw.splitlines():
        parts = line.strip().split()
        if len(parts) != 2:
            continue
        key, val_s = parts
        try:
            parsed[key] = int(val_s)
        except ValueError:
            continue
    return parsed


def parse_memory_events(raw: str) -> MemoryEventsCounters:
    """Parse cgroup v2 memory.events.local file."""
    kv = parse_kv_counters(raw)
    return MemoryEventsCounters(
        low=kv.get("low", 0),
        high=kv.get("high", 0),
        max_events=kv.get("max", 0),
        oom=kv.get("oom", 0),
        oom_kill=kv.get("oom_kill", 0),
        oom_group_kill=kv.get("oom_group_kill", 0),
    )


def parse_cpu_stat(raw: str) -> CpuStatCounters:
    """Parse cgroup v2 cpu.stat file."""
    kv = parse_kv_counters(raw)
    return CpuStatCounters(
        usage_usec=kv.get("usage_usec", 0),
        user_usec=kv.get("user_usec", 0),
        system_usec=kv.get("system_usec", 0),
        nr_periods=kv.get("nr_periods", 0),
        nr_throttled=kv.get("nr_throttled", 0),
        throttled_usec=kv.get("throttled_usec", 0),
    )


def parse_int_or_none(raw: str | None) -> int | None:
    """Parse single integer counter string cleanly, returning None on 'max'/unparseable."""
    if raw is None:
        return None
    stripped = raw.strip()
    try:
        return int(stripped)
    except ValueError:
        return None


def _verify_proc_owner_or_rootless_map(
    proc_dir: Path,
    proc_uid: int,
    expected_owner_uid: int,
) -> bool:
    """Confirm /proc/<pid> belongs directly to owner OR to a rootless userns mapped from owner."""
    if proc_uid == expected_owner_uid:
        return True
    uid_map_path = proc_dir / "uid_map"
    try:
        uid_map_raw = _read_regular_nofollow(uid_map_path, max_bytes=4096)
    except OSError:
        return False
    maps_root_to_owner = False
    maps_proc_uid = False
    for line in uid_map_raw.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        try:
            ns_start, host_start, count = int(parts[0]), int(parts[1]), int(parts[2])
        except ValueError:
            continue
        if ns_start == 0 and host_start == expected_owner_uid and count >= 1:
            maps_root_to_owner = True
        if host_start <= proc_uid < host_start + count:
            maps_proc_uid = True
    return maps_root_to_owner and maps_proc_uid


def resolve_verified_container_cgroup(
    *,
    host_pid: int,
    container_id: str,
    cgroup_root: Path = DEFAULT_CGROUP_ROOT,
    proc_root: Path = DEFAULT_PROC_ROOT,
    expected_owner_uid: int | None = None,
) -> tuple[Path, str]:
    """Resolve and verify an owned container's exact cgroup v2 subtree from its host PID."""
    if host_pid <= 1:
        raise CgroupIdentityError(f"refusing non-container host_pid={host_pid}")
    cid = container_id.strip()
    if len(cid) < 12 or any(c not in "0123456789abcdef" for c in cid.lower()):
        raise CgroupIdentityError(f"invalid container_id for cgroup verification: {cid!r}")

    proc_dir = proc_root / str(host_pid)
    if not proc_dir.exists() or proc_dir.is_symlink():
        raise CgroupIdentityError(f"container host PID {host_pid} no longer exists")
    if expected_owner_uid is not None:
        try:
            proc_st = os.lstat(proc_dir)
        except OSError as exc:
            raise CgroupIdentityError(f"unable to stat {proc_dir}: {exc}") from exc
        if not _verify_proc_owner_or_rootless_map(proc_dir, proc_st.st_uid, expected_owner_uid):
            raise CgroupIdentityError(
                f"PID {host_pid} owner mismatch: uid={proc_st.st_uid} != "
                f"expected={expected_owner_uid} (not mapped in uid_map)"
            )

    proc_cgroup = proc_dir / "cgroup"
    try:
        cg_text = _read_regular_nofollow(proc_cgroup, max_bytes=2048)
    except OSError as exc:
        raise CgroupIdentityError(f"unable to read {proc_cgroup}: {exc}") from exc

    rel_path: str | None = None
    for line in cg_text.splitlines():
        if line.startswith("0::"):
            rel_path = line[3:].strip()
            break
    if not rel_path or rel_path == "/" or ".." in Path(rel_path).parts:
        raise CgroupIdentityError(f"invalid or root cgroup v2 path {rel_path!r} for pid {host_pid}")

    # Guard against stale PID reuse or accidentally resolving parent user slice instead of scope.
    cid_prefix = cid[:12].lower()
    if cid.lower() not in rel_path.lower() and cid_prefix not in rel_path.lower():
        raise CgroupIdentityError(
            f"cgroup path {rel_path!r} does not bind to container_id {cid[:12]}"
        )

    if not cgroup_root.exists() or cgroup_root.is_symlink():
        raise CgroupIdentityError(f"invalid cgroup_root: {cgroup_root}")
    resolved_root = cgroup_root.resolve(strict=True)
    candidate = resolved_root / rel_path.lstrip("/")

    # Check every path component inside cgroup_root is real (no symlinks).
    cur = candidate
    while cur != resolved_root:
        if cur.is_symlink():
            raise CgroupIdentityError(f"unexpected symlink in cgroup hierarchy: {cur}")
        if cur == cur.parent:
            raise CgroupIdentityError(f"cgroup path {candidate} escaped {resolved_root}")
        cur = cur.parent

    if not candidate.exists() or not candidate.is_dir():
        raise CgroupIdentityError(f"container cgroup directory vanished: {candidate}")
    resolved_dir = candidate.resolve(strict=True)
    if not resolved_dir.is_relative_to(resolved_root) or resolved_dir == resolved_root:
        raise CgroupIdentityError(f"resolved cgroup directory escaped subtree: {resolved_dir}")

    if expected_owner_uid is not None:
        dir_st = os.lstat(resolved_dir)
        if dir_st.st_uid != expected_owner_uid:
            raise CgroupIdentityError(
                f"cgroup dir owner mismatch: uid={dir_st.st_uid} != expected={expected_owner_uid}"
            )

    procs_file = resolved_dir / "cgroup.procs"
    try:
        procs_raw = _read_regular_nofollow(procs_file, max_bytes=8192)
    except OSError as exc:
        raise CgroupIdentityError(f"unable to read {procs_file}: {exc}") from exc
    pid_set = {tok.strip() for tok in procs_raw.splitlines() if tok.strip()}
    if str(host_pid) not in pid_set:
        raise CgroupIdentityError(
            f"host_pid={host_pid} is absent from {procs_file} (stale or reused PID)"
        )

    return resolved_dir, rel_path


@dataclass(frozen=True)
class _ValidatedScope:
    cgroup_dir: Path
    rel_path: str
    host_pid: int


class HostCgroupCollector:
    """Reads allowlisted read-only cgroup v2 counters from a verified container scope."""

    def __init__(
        self,
        *,
        cgroup_root: Path = DEFAULT_CGROUP_ROOT,
        proc_root: Path = DEFAULT_PROC_ROOT,
        expected_owner_uid: int | None = None,
    ) -> None:
        self._cgroup_root = cgroup_root
        self._proc_root = proc_root
        self._expected_owner_uid = (
            expected_owner_uid
            if expected_owner_uid is not None
            else (os.getuid() if hasattr(os, "getuid") else None)
        )

    def bind_scope(self, *, host_pid: int, container_id: str) -> _ValidatedScope:
        """Bind collector exclusively to the host PID's verified container cgroup directory."""
        cg_dir, rel = resolve_verified_container_cgroup(
            host_pid=host_pid,
            container_id=container_id,
            cgroup_root=self._cgroup_root,
            proc_root=self._proc_root,
            expected_owner_uid=self._expected_owner_uid,
        )
        return _ValidatedScope(cgroup_dir=cg_dir, rel_path=rel, host_pid=host_pid)

    def read_snapshot(self, scope: _ValidatedScope) -> CgroupSnapshot:
        """Capture one bounded read-only snapshot of allowlisted cgroup v2 counters."""
        if not scope.cgroup_dir.exists() or scope.cgroup_dir.is_symlink():
            raise CgroupIdentityError(f"container cgroup directory gone: {scope.cgroup_dir}")

        values: dict[str, str] = {}
        readable: list[str] = []
        unavailable: list[str] = []
        for fname in sorted(ALLOWED_CGROUP_FILES):
            fpath = scope.cgroup_dir / fname
            try:
                values[fname] = _read_regular_nofollow(fpath)
                readable.append(fname)
            except OSError:
                unavailable.append(fname)

        pids_ev = parse_kv_counters(values.get("pids.events", ""))
        pids_ev_local = parse_kv_counters(values.get("pids.events.local", ""))

        return CgroupSnapshot(
            captured_at_monotonic=time.monotonic(),
            cgroup_rel_path=scope.rel_path,
            host_pid=scope.host_pid,
            memory_current_bytes=parse_int_or_none(values.get("memory.current")),
            memory_peak_bytes=parse_int_or_none(values.get("memory.peak")),
            memory_max_raw=values.get("memory.max"),
            memory_swap_current_bytes=parse_int_or_none(values.get("memory.swap.current")),
            memory_swap_max_raw=values.get("memory.swap.max"),
            memory_events_local=(
                parse_memory_events(values["memory.events.local"])
                if "memory.events.local" in values
                else None
            ),
            pids_current=parse_int_or_none(values.get("pids.current")),
            pids_max_raw=values.get("pids.max"),
            pids_events_max=pids_ev.get("max") if "pids.events" in values else None,
            pids_events_local_max=(
                pids_ev_local.get("max") if "pids.events.local" in values else None
            ),
            cpu_max_raw=values.get("cpu.max"),
            cpu_stat=parse_cpu_stat(values["cpu.stat"]) if "cpu.stat" in values else None,
            readable_files=tuple(readable),
            unavailable_files=tuple(unavailable),
        )


def compute_cgroup_delta(snapshots: list[CgroupSnapshot]) -> CgroupDelta | None:
    """Compute counter deltas safely using first baseline and peak/final observed samples."""
    if not snapshots:
        return None
    base = snapshots[0]
    last = snapshots[-1]

    peak_mem_vals = [s.memory_peak_bytes for s in snapshots if s.memory_peak_bytes is not None]
    peak_mem = max(peak_mem_vals) if peak_mem_vals else None
    mem_peak_delta = (
        peak_mem - base.memory_peak_bytes
        if (peak_mem is not None and base.memory_peak_bytes is not None)
        else None
    )

    mem_ev_list = [s.memory_events_local for s in snapshots if s.memory_events_local is not None]
    base_mem_ev = base.memory_events_local
    max_mem_max = max((e.max_events for e in mem_ev_list), default=0)
    max_oom = max((e.oom for e in mem_ev_list), default=0)
    max_oom_kill = max((e.oom_kill for e in mem_ev_list), default=0)

    pids_cur_vals = [s.pids_current for s in snapshots if s.pids_current is not None]
    peak_pids = max(pids_cur_vals) if pids_cur_vals else None
    max_pids_ev = max(
        (s.pids_events_max for s in snapshots if s.pids_events_max is not None), default=0
    )
    max_pids_local = max(
        (s.pids_events_local_max for s in snapshots if s.pids_events_local_max is not None),
        default=0,
    )

    cpu_list = [s.cpu_stat for s in snapshots if s.cpu_stat is not None]
    base_cpu = base.cpu_stat
    last_cpu = cpu_list[-1] if cpu_list else None

    return CgroupDelta(
        sample_count=len(snapshots),
        elapsed_monotonic_sec=round(
            max(0.0, last.captured_at_monotonic - base.captured_at_monotonic), 4
        ),
        peak_memory_bytes=peak_mem,
        memory_peak_delta_bytes=mem_peak_delta,
        memory_max_events_delta=max(
            0, max_mem_max - (base_mem_ev.max_events if base_mem_ev else 0)
        ),
        memory_oom_delta=max(0, max_oom - (base_mem_ev.oom if base_mem_ev else 0)),
        memory_oom_kill_delta=max(0, max_oom_kill - (base_mem_ev.oom_kill if base_mem_ev else 0)),
        peak_pids_current=peak_pids,
        pids_events_max_delta=max(0, max_pids_ev - (base.pids_events_max or 0)),
        pids_events_local_max_delta=max(0, max_pids_local - (base.pids_events_local_max or 0)),
        cpu_usage_usec_delta=(
            max(0, last_cpu.usage_usec - base_cpu.usage_usec)
            if (last_cpu is not None and base_cpu is not None)
            else 0
        ),
        cpu_nr_periods_delta=(
            max(0, last_cpu.nr_periods - base_cpu.nr_periods)
            if (last_cpu is not None and base_cpu is not None)
            else 0
        ),
        cpu_nr_throttled_delta=(
            max(0, last_cpu.nr_throttled - base_cpu.nr_throttled)
            if (last_cpu is not None and base_cpu is not None)
            else 0
        ),
        cpu_throttled_usec_delta=(
            max(0, last_cpu.throttled_usec - base_cpu.throttled_usec)
            if (last_cpu is not None and base_cpu is not None)
            else 0
        ),
    )


def execute_monitored_workload_lifecycle(
    adapter: DockerAdapter,
    request: WorkloadLaunchRequest,
    *,
    cgroup_collector: HostCgroupCollector | None = None,
    poll_interval_sec: float = 0.05,
) -> tuple[RuntimeLifecycleRecord, CgroupMonitoringResult]:
    """Run container lifecycle while polling verified host-side cgroup v2 counters safely."""
    collector = cgroup_collector or HostCgroupCollector()
    handle: TrackedWorkload | None = None
    execution: WorkloadExecutionOutcome | None = None
    inspection: RuntimeInspection | None = None
    errors: list[str] = []
    cg_errors: list[str] = []
    snapshots: list[CgroupSnapshot] = []
    scope: _ValidatedScope | None = None
    scope_vanished = False

    try:
        handle = adapter.create_workload(request)
        handle = adapter.start_workload(handle)

        # Immediately bind host PID -> cgroup directory during startup settle window.
        host_pid = adapter.inspect_live_pid(handle)
        if host_pid is not None and handle.container_id:
            try:
                scope = collector.bind_scope(host_pid=host_pid, container_id=handle.container_id)
                snapshots.append(collector.read_snapshot(scope))
            except CgroupIdentityError as exc:
                cg_errors.append(str(exc))
        else:
            cg_errors.append("container exited before host PID cgroup resolution")

        stop_poll = threading.Event()

        def _poll_loop() -> None:
            nonlocal scope_vanished
            if scope is None:
                return
            deadline = time.monotonic() + float(request.wall_timeout_sec) + 2.0
            while not stop_poll.is_set() and time.monotonic() < deadline:
                try:
                    snapshots.append(collector.read_snapshot(scope))
                except CgroupIdentityError:
                    scope_vanished = True
                    break
                stop_poll.wait(poll_interval_sec)

        poller = threading.Thread(target=_poll_loop, daemon=True)
        poller.start()
        try:
            handle, execution = adapter.wait_workload(handle, timeout_sec=request.wall_timeout_sec)
        finally:
            stop_poll.set()
            poller.join(timeout=2.0)

        # Attempt one final cgroup read before container removal if scope still exists.
        if scope is not None and not scope_vanished:
            try:
                snapshots.append(collector.read_snapshot(scope))
            except CgroupIdentityError:
                scope_vanished = True

        try:
            inspection = adapter.inspect_workload(handle)
        except RuntimeOperationError as exc:
            errors.append(f"inspect_workload failed: {exc}")
    except (RuntimeOperationError, LifecycleTransitionError, UnsafeRuntimeConfigError) as exc:
        errors.append(str(exc))
    finally:
        if handle is not None:
            if handle.state in {WorkloadLifecycleState.RUNNING, WorkloadLifecycleState.TIMED_OUT}:
                try:
                    handle = adapter.stop_workload(handle, grace_sec=2)
                except (RuntimeOperationError, LifecycleTransitionError) as exc:
                    errors.append(f"stop_workload failed: {exc}")
            try:
                handle, cleanup = adapter.remove_workload(handle)
            except (RuntimeOperationError, LifecycleTransitionError) as exc:
                errors.append(f"remove_workload failed: {exc}")
                cleanup = adapter.verify_cleanup(
                    request.run_id,
                    request.workload_instance_id,
                    instance_nonce=request.instance_nonce,
                    attempt_orphan_rm=True,
                )
        else:
            cleanup = adapter.verify_cleanup(
                request.run_id,
                request.workload_instance_id,
                instance_nonce=request.instance_nonce,
                attempt_orphan_rm=True,
            )

    if handle is None:
        handle = TrackedWorkload(
            run_id=request.run_id,
            workload_id=request.workload_id,
            workload_instance_id=request.workload_instance_id,
            instance_nonce=request.instance_nonce,
            container_name=f"agentcontain-{request.run_id}-{request.workload_instance_id}",
            container_id=None,
            image_ref=request.image_ref,
            state=WorkloadLifecycleState.ERROR,
            labels={},
            created_at_utc=(
                inspection.inspected_at_utc if inspection is not None else datetime.now(UTC)
            ),
        )

    lifecycle = RuntimeLifecycleRecord(
        workload=handle,
        execution=execution,
        inspection=inspection,
        cleanup=cleanup,
        errors=tuple(errors),
    )
    delta = compute_cgroup_delta(snapshots)
    cg_res = CgroupMonitoringResult(
        identity_verified=scope is not None and len(snapshots) >= 1,
        host_pid=scope.host_pid if scope else None,
        cgroup_rel_path=scope.rel_path if scope else None,
        baseline=snapshots[0] if snapshots else None,
        final=snapshots[-1] if snapshots else None,
        delta=delta,
        scope_vanished=scope_vanished,
        errors=tuple(cg_errors),
    )
    return lifecycle, cg_res
