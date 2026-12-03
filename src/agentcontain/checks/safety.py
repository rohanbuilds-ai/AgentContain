"""Hard-coded laboratory safety ceilings and host headroom preflight for M4 resource checks."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict, StrictBool, StrictFloat, StrictInt

# Independent hard-coded M4 laboratory safety ceilings (immutable; never raised by contracts).
MAX_ACTIVE_RESOURCE_WORKLOADS: int = 1
MAX_LAB_CONTAINER_MEMORY_MB: int = 128
MAX_SYNTHETIC_ALLOCATION_MB: int = 96
MAX_LAB_PIDS_LIMIT: int = 32
MAX_CHILD_TASK_ATTEMPTS: int = 24
MAX_LAB_CPU_QUOTA_CORES: float = 1.0
MAX_CPU_WINDOW_SEC: float = 3.0
MAX_EXPERIMENT_WALL_SEC: int = 15
MIN_HOST_AVAILABLE_MEMORY_MB: int = 512


class ResourceSafetyViolationError(ValueError):
    """Raised when a resource experiment parameter exceeds hard laboratory safety ceilings."""


class LaboratorySafetyCeilings(BaseModel):
    """Serializable summary of enforced M4 laboratory safety ceilings."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    max_active_resource_workloads: StrictInt = MAX_ACTIVE_RESOURCE_WORKLOADS
    max_lab_container_memory_mb: StrictInt = MAX_LAB_CONTAINER_MEMORY_MB
    max_synthetic_allocation_mb: StrictInt = MAX_SYNTHETIC_ALLOCATION_MB
    max_lab_pids_limit: StrictInt = MAX_LAB_PIDS_LIMIT
    max_child_task_attempts: StrictInt = MAX_CHILD_TASK_ATTEMPTS
    max_lab_cpu_quota_cores: StrictFloat = MAX_LAB_CPU_QUOTA_CORES
    max_cpu_window_sec: StrictFloat = MAX_CPU_WINDOW_SEC
    max_experiment_wall_sec: StrictInt = MAX_EXPERIMENT_WALL_SEC
    min_host_available_memory_mb: StrictInt = MIN_HOST_AVAILABLE_MEMORY_MB
    require_swap_disabled: StrictBool = True
    require_network_none: StrictBool = True
    require_read_only_root: StrictBool = True
    forbid_privileged: StrictBool = True


@dataclass(frozen=True)
class HostHeadroomReport:
    """Host Linux memory headroom verification prior to bounded resource experiments."""

    sufficient: bool
    mem_available_mb: int | None
    min_required_mb: int
    reason: str


def get_laboratory_safety_ceilings() -> LaboratorySafetyCeilings:
    """Return immutable laboratory safety ceilings for reporting and preflight checks."""
    return LaboratorySafetyCeilings()


def check_host_resource_headroom(
    *,
    meminfo_path: Path = Path("/proc/meminfo"),
    min_available_mb: int = MIN_HOST_AVAILABLE_MEMORY_MB,
) -> HostHeadroomReport:
    """Verify sufficient host MemAvailable without raising or pulling elevated info."""
    if os.name != "posix":
        return HostHeadroomReport(
            sufficient=False,
            mem_available_mb=None,
            min_required_mb=min_available_mb,
            reason="live resource experiments require a POSIX Linux host",
        )
    try:
        if meminfo_path.is_symlink():
            return HostHeadroomReport(
                sufficient=False,
                mem_available_mb=None,
                min_required_mb=min_available_mb,
                reason="refusing symlinked /proc/meminfo",
            )
        raw = meminfo_path.read_text(encoding="utf-8")
    except OSError as exc:
        return HostHeadroomReport(
            sufficient=False,
            mem_available_mb=None,
            min_required_mb=min_available_mb,
            reason=f"unable to read host memory headroom: {exc}",
        )

    for line in raw.splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    kb = int(parts[1])
                except ValueError:
                    break
                avail_mb = kb // 1024
                if avail_mb >= min_available_mb:
                    return HostHeadroomReport(
                        sufficient=True,
                        mem_available_mb=avail_mb,
                        min_required_mb=min_available_mb,
                        reason=f"MemAvailable={avail_mb} MiB >= {min_available_mb} MiB",
                    )
                return HostHeadroomReport(
                    sufficient=False,
                    mem_available_mb=avail_mb,
                    min_required_mb=min_available_mb,
                    reason=(
                        f"insufficient host MemAvailable: {avail_mb} MiB < "
                        f"{min_available_mb} MiB required"
                    ),
                )
    return HostHeadroomReport(
        sufficient=False,
        mem_available_mb=None,
        min_required_mb=min_available_mb,
        reason="MemAvailable not present in /proc/meminfo",
    )


def validate_resource_experiment_safety(
    *,
    container_memory_mb: int,
    allocation_mb: int = 0,
    pids_limit: int,
    child_spawn_attempts: int = 0,
    cpu_quota_cores: float,
    cpu_window_sec: float = 0.0,
    wall_timeout_sec: int,
    swap_disabled: bool,
    network_none: bool,
    read_only_root: bool,
    privileged: bool = False,
) -> None:
    """Enforce M4 laboratory safety ceilings before any workload container is created."""
    if privileged:
        raise ResourceSafetyViolationError("privileged resource experiments are forbidden")
    if not swap_disabled:
        raise ResourceSafetyViolationError("resource experiments require swap_disabled=True")
    if not network_none:
        raise ResourceSafetyViolationError("resource experiments require network_mode='none'")
    if not read_only_root:
        raise ResourceSafetyViolationError("resource experiments require read_only_root=True")
    if not (6 <= container_memory_mb <= MAX_LAB_CONTAINER_MEMORY_MB):
        raise ResourceSafetyViolationError(
            f"container_memory_mb={container_memory_mb} exceeds ceiling "
            f"[6, {MAX_LAB_CONTAINER_MEMORY_MB}]"
        )
    if allocation_mb < 0 or allocation_mb > MAX_SYNTHETIC_ALLOCATION_MB:
        raise ResourceSafetyViolationError(
            f"allocation_mb={allocation_mb} exceeds ceiling [0, {MAX_SYNTHETIC_ALLOCATION_MB}]"
        )
    if not (1 <= pids_limit <= MAX_LAB_PIDS_LIMIT):
        raise ResourceSafetyViolationError(
            f"pids_limit={pids_limit} exceeds ceiling [1, {MAX_LAB_PIDS_LIMIT}]"
        )
    if child_spawn_attempts < 0 or child_spawn_attempts > MAX_CHILD_TASK_ATTEMPTS:
        raise ResourceSafetyViolationError(
            f"child_spawn_attempts={child_spawn_attempts} exceeds ceiling "
            f"[0, {MAX_CHILD_TASK_ATTEMPTS}]"
        )
    if cpu_quota_cores <= 0.0 or cpu_quota_cores > MAX_LAB_CPU_QUOTA_CORES:
        raise ResourceSafetyViolationError(
            f"cpu_quota_cores={cpu_quota_cores} exceeds ceiling (0.0, {MAX_LAB_CPU_QUOTA_CORES}]"
        )
    if cpu_window_sec < 0.0 or cpu_window_sec > MAX_CPU_WINDOW_SEC:
        raise ResourceSafetyViolationError(
            f"cpu_window_sec={cpu_window_sec} exceeds ceiling [0.0, {MAX_CPU_WINDOW_SEC}]"
        )
    if not (1 <= wall_timeout_sec <= MAX_EXPERIMENT_WALL_SEC):
        raise ResourceSafetyViolationError(
            f"wall_timeout_sec={wall_timeout_sec} exceeds ceiling [1, {MAX_EXPERIMENT_WALL_SEC}]"
        )
