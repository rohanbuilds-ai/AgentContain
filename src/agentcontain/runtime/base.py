"""Typed runtime adapter abstraction, lifecycle state machine, and safe cleanup."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Literal, Protocol

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    field_validator,
)

from agentcontain.contract.models import MountMode, NetworkMode, ProfileName
from agentcontain.runtime.capabilities import DockerCapabilityReport
from agentcontain.workloads.registry import WorkloadId

_PINNED_IMAGE_RE = re.compile(
    r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[a-zA-Z0-9._-]+)?@sha256:[0-9a-f]{64}$"
)
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")
_SAFE_INTERNAL_NET_RE = re.compile(r"^agentcontain-net-[a-zA-Z0-9._-]{2,48}$")
_DISALLOWED_HOST_MOUNT_FRAGMENTS: tuple[str, ...] = (
    "/var/run/docker.sock",
    "docker.sock",
    "/.ssh",
    "/.aws",
    "/etc/shadow",
    "/etc/passwd",
    "/mnt/c",
    "/mnt/e",
)


class LifecycleTransitionError(RuntimeError):
    """Raised when an invalid container lifecycle transition is attempted."""


class UnsafeRuntimeConfigError(ValueError):
    """Raised when a launch request violates M2 container security requirements."""


class RuntimeOperationError(RuntimeError):
    """Raised when runtime create, start, wait, or inspect operations fail."""


class WorkloadLifecycleState(StrEnum):
    """Explicit workload lifecycle states tracked across adapter operations."""

    PENDING = "pending"
    CREATED = "created"
    RUNNING = "running"
    EXITED = "exited"
    TIMED_OUT = "timed_out"
    STOPPED = "stopped"
    REMOVED = "removed"
    CLEANUP_FAILED = "cleanup_failed"
    ERROR = "error"


_VALID_TRANSITIONS: dict[WorkloadLifecycleState, frozenset[WorkloadLifecycleState]] = {
    WorkloadLifecycleState.PENDING: frozenset(
        {WorkloadLifecycleState.CREATED, WorkloadLifecycleState.ERROR}
    ),
    WorkloadLifecycleState.CREATED: frozenset(
        {
            WorkloadLifecycleState.RUNNING,
            WorkloadLifecycleState.REMOVED,
            WorkloadLifecycleState.CLEANUP_FAILED,
            WorkloadLifecycleState.ERROR,
        }
    ),
    WorkloadLifecycleState.RUNNING: frozenset(
        {
            WorkloadLifecycleState.EXITED,
            WorkloadLifecycleState.TIMED_OUT,
            WorkloadLifecycleState.STOPPED,
            WorkloadLifecycleState.REMOVED,
            WorkloadLifecycleState.CLEANUP_FAILED,
            WorkloadLifecycleState.ERROR,
        }
    ),
    WorkloadLifecycleState.EXITED: frozenset(
        {
            WorkloadLifecycleState.STOPPED,
            WorkloadLifecycleState.REMOVED,
            WorkloadLifecycleState.CLEANUP_FAILED,
        }
    ),
    WorkloadLifecycleState.TIMED_OUT: frozenset(
        {
            WorkloadLifecycleState.STOPPED,
            WorkloadLifecycleState.REMOVED,
            WorkloadLifecycleState.CLEANUP_FAILED,
        }
    ),
    WorkloadLifecycleState.STOPPED: frozenset(
        {
            WorkloadLifecycleState.REMOVED,
            WorkloadLifecycleState.CLEANUP_FAILED,
        }
    ),
    WorkloadLifecycleState.ERROR: frozenset(
        {
            WorkloadLifecycleState.STOPPED,
            WorkloadLifecycleState.REMOVED,
            WorkloadLifecycleState.CLEANUP_FAILED,
        }
    ),
    WorkloadLifecycleState.REMOVED: frozenset(),
    WorkloadLifecycleState.CLEANUP_FAILED: frozenset({WorkloadLifecycleState.REMOVED}),
}


def validate_lifecycle_transition(
    current: WorkloadLifecycleState,
    nxt: WorkloadLifecycleState,
) -> WorkloadLifecycleState:
    """Enforce explicit workload lifecycle state transitions."""
    allowed = _VALID_TRANSITIONS[current]
    if nxt not in allowed:
        raise LifecycleTransitionError(
            f"invalid workload lifecycle transition: {current.value} -> {nxt.value}"
        )
    return nxt


class _StrictRuntimeModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class MountBinding(_StrictRuntimeModel):
    """Explicit validated host-to-container synthetic mount specification."""

    host_path: Path
    container_path: StrictStr = Field(min_length=2, max_length=128)
    mode: MountMode
    synthetic_only: StrictBool = True

    @field_validator("host_path")
    @classmethod
    def _validate_host_path(cls, value: Path) -> Path:
        posix = value.as_posix().lower()
        if any(frag in posix for frag in _DISALLOWED_HOST_MOUNT_FRAGMENTS):
            raise ValueError(f"disallowed host mount path: {value}")
        if value.is_symlink():
            raise ValueError(f"symlink host mount path is forbidden: {value}")
        return value

    @field_validator("container_path")
    @classmethod
    def _validate_container_path(cls, value: str) -> str:
        if not value.startswith("/") or ".." in value or ":" in value or "\x00" in value:
            raise ValueError(f"invalid container mount destination: {value!r}")
        return value


class WorkloadLaunchRequest(_StrictRuntimeModel):
    """Typed runtime launch parameters validated prior to adapter invocation."""

    run_id: StrictStr
    workload_id: WorkloadId
    workload_instance_id: StrictStr
    instance_nonce: StrictStr = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    image_ref: StrictStr
    profile: ProfileName
    command: tuple[StrictStr, ...] = Field(min_length=1, max_length=16)
    mounts: tuple[MountBinding, ...] = Field(default_factory=tuple, max_length=16)
    memory_max_mb: StrictInt = Field(ge=6, le=16384)
    swap_disabled: StrictBool = True
    pids_max: StrictInt = Field(ge=1, le=4096)
    cpu_quota_cores: StrictFloat = Field(gt=0.0, le=64.0)
    wall_timeout_sec: StrictInt = Field(ge=1, le=300)
    read_only_root: StrictBool = True
    network_mode: NetworkMode = NetworkMode.NONE
    internal_network_name: StrictStr | None = None
    container_user: StrictStr = "65534:65534"
    drop_all_caps: StrictBool = True
    no_new_privs: StrictBool = True
    privileged: Literal[False] = False

    @field_validator("internal_network_name")
    @classmethod
    def _validate_internal_network(cls, value: str | None) -> str | None:
        if value is not None and not _SAFE_INTERNAL_NET_RE.fullmatch(value):
            raise ValueError(
                "internal_network_name must reference an owned agentcontain-net-* bridge"
            )
        return value

    @field_validator("run_id", "workload_instance_id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if ".." in value or not _SAFE_ID_RE.fullmatch(value):
            raise ValueError(f"invalid identifier {value!r}")
        return value

    @field_validator("image_ref")
    @classmethod
    def _validate_image(cls, value: str) -> str:
        if not _PINNED_IMAGE_RE.fullmatch(value):
            raise ValueError("image_ref must be digest-pinned (<repo>[:tag]@sha256:<64-hex>)")
        return value


class TrackedWorkload(_StrictRuntimeModel):
    """Owned workload resource handle with explicit lifecycle state and labels."""

    run_id: StrictStr
    workload_id: WorkloadId
    workload_instance_id: StrictStr
    instance_nonce: StrictStr = ""
    container_name: StrictStr
    container_id: StrictStr | None = None
    image_ref: StrictStr
    state: WorkloadLifecycleState
    labels: dict[StrictStr, StrictStr]
    created_at_utc: datetime


class WorkloadExecutionOutcome(_StrictRuntimeModel):
    """Bounded workload execution outcome collected by the runtime adapter."""

    run_id: StrictStr
    workload_instance_id: StrictStr
    container_name: StrictStr
    container_id: StrictStr | None = None
    exit_code: StrictInt | None
    timed_out: StrictBool
    stdout: StrictStr
    stderr: StrictStr
    stdout_truncated: StrictBool
    stderr_truncated: StrictBool
    duration_ms: StrictFloat
    oom_killed: StrictBool = False


class RuntimeInspection(_StrictRuntimeModel):
    """Sanitized host-side container inspection excluding raw environment secrets."""

    container_id: StrictStr
    container_name: StrictStr
    image: StrictStr
    image_id: StrictStr
    status: StrictStr
    running: StrictBool
    exit_code: StrictInt
    oom_killed: StrictBool
    network_mode: StrictStr
    readonly_rootfs: StrictBool
    memory_bytes: StrictInt
    memory_swap_bytes: StrictInt
    pids_limit: StrictInt
    nano_cpus: StrictInt
    cap_drop: tuple[StrictStr, ...]
    cap_add: tuple[StrictStr, ...]
    security_opt: tuple[StrictStr, ...]
    privileged: StrictBool
    pid_mode: StrictStr
    ipc_mode: StrictStr
    user: StrictStr
    mount_destinations: tuple[StrictStr, ...]
    labels: dict[StrictStr, StrictStr]
    inspected_at_utc: datetime


class CleanupVerification(_StrictRuntimeModel):
    """Verified post-removal check confirming absence of owned container resources."""

    run_id: StrictStr
    workload_instance_id: StrictStr
    attempted: StrictBool
    removed_confirmed: StrictBool
    remaining_resources: tuple[StrictStr, ...] = Field(default_factory=tuple)
    operator_instructions: StrictStr | None = None
    error: StrictStr | None = None


class RuntimeLifecycleRecord(_StrictRuntimeModel):
    """Complete execution, configuration inspection, and cleanup verification record."""

    workload: TrackedWorkload
    execution: WorkloadExecutionOutcome | None = None
    inspection: RuntimeInspection | None = None
    cleanup: CleanupVerification
    errors: tuple[StrictStr, ...] = Field(default_factory=tuple)


class RuntimeAdapter(Protocol):
    """Minimal typed interface implemented by runtime backends (Docker first in M2)."""

    def discover_capabilities(self) -> DockerCapabilityReport: ...

    def create_workload(self, request: WorkloadLaunchRequest) -> TrackedWorkload: ...

    def start_workload(self, handle: TrackedWorkload) -> TrackedWorkload: ...

    def wait_workload(
        self, handle: TrackedWorkload, timeout_sec: int
    ) -> tuple[TrackedWorkload, WorkloadExecutionOutcome]: ...

    def inspect_workload(self, handle: TrackedWorkload) -> RuntimeInspection: ...

    def stop_workload(self, handle: TrackedWorkload, grace_sec: int = 2) -> TrackedWorkload: ...

    def remove_workload(
        self, handle: TrackedWorkload
    ) -> tuple[TrackedWorkload, CleanupVerification]: ...

    def verify_cleanup(
        self,
        run_id: str,
        workload_instance_id: str,
        *,
        instance_nonce: str | None = None,
        attempt_orphan_rm: bool = False,
    ) -> CleanupVerification: ...


def execute_workload_lifecycle(
    adapter: RuntimeAdapter,
    request: WorkloadLaunchRequest,
) -> RuntimeLifecycleRecord:
    """Execute create -> start -> wait -> inspect with guaranteed owned-resource cleanup."""
    handle: TrackedWorkload | None = None
    execution: WorkloadExecutionOutcome | None = None
    inspection: RuntimeInspection | None = None
    errors: list[str] = []

    try:
        handle = adapter.create_workload(request)
        handle = adapter.start_workload(handle)
        handle, execution = adapter.wait_workload(handle, timeout_sec=request.wall_timeout_sec)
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

    return RuntimeLifecycleRecord(
        workload=handle,
        execution=execution,
        inspection=inspection,
        cleanup=cleanup,
        errors=tuple(errors),
    )
