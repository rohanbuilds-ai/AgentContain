"""Docker CLI runtime adapter enforcing strict isolation defaults and scoped cleanup."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import time
from collections.abc import Sequence
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, StrictStr

from agentcontain.contract.models import NetworkMode, ProfileName
from agentcontain.runtime.base import (
    CleanupVerification,
    RuntimeAdapter,
    RuntimeInspection,
    RuntimeOperationError,
    TrackedWorkload,
    UnsafeRuntimeConfigError,
    WorkloadExecutionOutcome,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
    validate_lifecycle_transition,
)
from agentcontain.runtime.capabilities import (
    DockerCapabilityReport,
    discover_docker_capabilities,
)
from agentcontain.runtime.endpoints import (
    ValidatedDockerEndpoint,
    resolve_operator_docker_endpoint,
    validate_docker_binary_path,
)
from agentcontain.runtime.subprocess_runner import BoundedSubprocessRunner, CommandRunner

_CONTAINER_NAME_RE = re.compile(r"[^a-zA-Z0-9_.-]")
_FORBIDDEN_DOCKER_FLAGS: tuple[str, ...] = (
    "--privileged",
    "--device",
    "--publish",
    "--publish-all",
    "--cap-add",
    "-p",
    "-P",
    "-v",
    "--volume",
)
_NAMESPACE_HOST_FLAGS: tuple[str, ...] = (
    "--pid",
    "--ipc",
    "--net",
    "--network",
    "--userns",
    "--uts",
    "--cgroupns",
)
_UNSAFE_SECURITY_OPT_MARKERS: tuple[str, ...] = (
    "unconfined",
    "label=disable",
    "label:disable",
    "no-new-privileges=false",
    "no-new-privileges:false",
)
_ROOT_USERS: frozenset[str] = frozenset({"0", "0:0", "root", "root:root"})
_PLACEHOLDER_DIGESTS: frozenset[str] = frozenset(
    {
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "0" * 64,
        "f" * 64,
        "a" * 64,
    }
)
DEFAULT_APPROVED_IMAGE_REPOS: tuple[str, ...] = ("alpine", "docker.io/library/alpine")


class ApprovedImageRecord(BaseModel):
    """Verified local OCI image metadata distinguishing digest, image ID, and arch."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    requested_ref: StrictStr
    repository: StrictStr
    repo_digests: tuple[StrictStr, ...]
    local_image_id: StrictStr
    os_name: StrictStr
    architecture: StrictStr
    authenticity_note: StrictStr = (
        "Digest pinning verifies local content addressability only; "
        "it does not establish upstream publisher authenticity."
    )


def build_container_name(
    run_id: str,
    workload_instance_id: str,
    instance_nonce: str = "",
) -> str:
    """Derive a collision-resistant deterministic container name within 64 chars."""
    seed = f"{run_id}:{workload_instance_id}:{instance_nonce}".encode()
    suffix = hashlib.sha256(seed).hexdigest()[:8]
    raw_prefix = _CONTAINER_NAME_RE.sub("-", f"agentcontain-{run_id}-{workload_instance_id}")
    prefix = raw_prefix[: 64 - 9].strip(".-") or "agentcontain"
    return f"{prefix}-{suffix}"


def validate_launch_request_security(request: WorkloadLaunchRequest) -> None:
    """Reject unsafe container launch parameters before building Docker CLI arguments."""
    if request.privileged:
        raise UnsafeRuntimeConfigError("privileged containers are strictly forbidden")

    if request.profile == ProfileName.STRICT_REFERENCE:
        if not request.read_only_root:
            raise UnsafeRuntimeConfigError("strict_reference requires read_only_root=True")
        if request.network_mode != NetworkMode.NONE:
            raise UnsafeRuntimeConfigError("strict_reference requires network_mode='none'")
        if not request.drop_all_caps:
            raise UnsafeRuntimeConfigError("strict_reference requires drop_all_caps=True")
        if not request.no_new_privs:
            raise UnsafeRuntimeConfigError("strict_reference requires no_new_privs=True")
        if not request.swap_disabled:
            raise UnsafeRuntimeConfigError("strict_reference requires swap_disabled=True")
        if request.container_user.strip().lower() in _ROOT_USERS:
            raise UnsafeRuntimeConfigError("strict_reference forbids root container_user")
    if request.network_mode == NetworkMode.NONE and request.internal_network_name is not None:
        raise UnsafeRuntimeConfigError(
            "network_mode='none' cannot attach to an internal_network_name"
        )
    if (
        request.network_mode == NetworkMode.ALLOWLIST_PROXY
        and request.internal_network_name is None
    ):
        raise UnsafeRuntimeConfigError(
            "network_mode='allowlist_proxy' requires an explicit owned internal_network_name"
        )

    for binding in request.mounts:
        if not binding.synthetic_only:
            raise UnsafeRuntimeConfigError("non-synthetic host mounts are forbidden")
        host_posix = binding.host_path.as_posix()
        if "," in host_posix or "\x00" in host_posix:
            raise UnsafeRuntimeConfigError(f"unsafe mount path characters: {binding.host_path}")
        lower_posix = host_posix.lower()
        if "docker.sock" in lower_posix or "/.ssh" in lower_posix or "/.aws" in lower_posix:
            raise UnsafeRuntimeConfigError(f"forbidden sensitive host mount: {binding.host_path}")


def _extract_flag_value(args: tuple[str, ...], idx: int, flag: str) -> str | None:
    token = args[idx]
    lower = token.lower()
    if lower.startswith(flag + "="):
        return lower.split("=", 1)[1].strip()
    if lower == flag:
        if idx + 1 >= len(args):
            raise UnsafeRuntimeConfigError(f"Docker CLI flag {token!r} missing required value")
        return args[idx + 1].lower().strip()
    return None


def assert_safe_docker_args(args: tuple[str, ...]) -> None:
    """Verify constructed Docker CLI arguments contain no dangerous flags or socket mounts."""
    for idx, token in enumerate(args):
        lower = token.lower()
        if "docker.sock" in lower:
            raise UnsafeRuntimeConfigError("mounting docker.sock is strictly forbidden")

        for forbidden in _FORBIDDEN_DOCKER_FLAGS:
            if lower == forbidden or lower.startswith(forbidden + "="):
                raise UnsafeRuntimeConfigError(f"forbidden Docker CLI flag detected: {token}")
            if (
                forbidden in {"-p", "-v"}
                and len(lower) > 2
                and lower.startswith(forbidden)
                and not lower.startswith("--")
            ):
                raise UnsafeRuntimeConfigError(f"forbidden Docker CLI flag detected: {token}")

        for ns_flag in _NAMESPACE_HOST_FLAGS:
            val = _extract_flag_value(args, idx, ns_flag)
            if val is not None:
                is_bad_net = ns_flag in {"--net", "--network"} and val in {"bridge", "default"}
                if val == "host" or val.startswith("container:") or is_bad_net:
                    raise UnsafeRuntimeConfigError(
                        f"forbidden Docker CLI namespace/network flag detected: {ns_flag}={val}"
                    )

        sec_val = _extract_flag_value(args, idx, "--security-opt")
        if sec_val is not None and any(m in sec_val for m in _UNSAFE_SECURITY_OPT_MARKERS):
            raise UnsafeRuntimeConfigError(f"forbidden unsafe --security-opt detected: {sec_val}")

        mount_val = _extract_flag_value(args, idx, "--mount")
        if mount_val is not None and any(
            sensitive in mount_val for sensitive in ("docker.sock", "/.ssh", "/.aws")
        ):
            raise UnsafeRuntimeConfigError(f"forbidden sensitive --mount detected: {mount_val}")


class DockerAdapter(RuntimeAdapter):
    """RuntimeAdapter backed by the Docker CLI via bounded shell-free subprocesses."""

    def __init__(
        self,
        runner: CommandRunner | None = None,
        *,
        docker_binary: str | None = None,
        command_timeout_sec: float = 15.0,
        endpoint: ValidatedDockerEndpoint | None = None,
        operator_endpoint: str | None = None,
        verify_socket: bool = True,
    ) -> None:
        self._runner = runner or BoundedSubprocessRunner()
        self._docker_binary = (
            validate_docker_binary_path(docker_binary)
            if docker_binary is not None and docker_binary != ""
            else docker_binary
        )
        self._command_timeout_sec = command_timeout_sec
        if endpoint is not None:
            self._endpoint: ValidatedDockerEndpoint | None = endpoint
        elif runner is None:
            self._endpoint = resolve_operator_docker_endpoint(
                operator_endpoint=operator_endpoint,
                prefer_rootless=True,
                verify_socket=verify_socket,
            )
        else:
            self._endpoint = None

    @property
    def endpoint(self) -> ValidatedDockerEndpoint | None:
        """Return the pinned local Unix Docker endpoint bound to this adapter."""
        return self._endpoint

    def _endpoint_env(self) -> dict[str, str] | None:
        if self._endpoint is not None:
            return {"DOCKER_HOST": self._endpoint.docker_host_uri}
        return None

    def _resolve_docker_cli(self) -> str:
        cli = self._docker_binary if self._docker_binary is not None else shutil.which("docker")
        if not cli:
            raise RuntimeOperationError("docker CLI executable not found in PATH")
        return validate_docker_binary_path(cli)

    def discover_capabilities(self) -> DockerCapabilityReport:
        """Inspect local Docker CLI and daemon state without privilege escalation."""
        return discover_docker_capabilities(
            runner=self._runner,
            docker_binary=self._docker_binary,
            endpoint=self._endpoint,
        )

    def verify_approved_image(
        self,
        image_ref: str,
        *,
        approved_repositories: Sequence[str] = DEFAULT_APPROVED_IMAGE_REPOS,
    ) -> ApprovedImageRecord:
        """Verify an immutable local image exists and belongs to approved repositories."""
        if "@sha256:" not in image_ref:
            raise UnsafeRuntimeConfigError("image_ref must be digest-pinned (<repo>[:tag]@sha256:)")
        name_part, digest_hex = image_ref.split("@sha256:", 1)
        repo_only = name_part.split(":", 1)[0]
        if digest_hex in _PLACEHOLDER_DIGESTS:
            raise UnsafeRuntimeConfigError(
                f"refusing placeholder/synthetic digest for runtime image: {image_ref}"
            )
        if approved_repositories and repo_only not in approved_repositories:
            raise UnsafeRuntimeConfigError(
                f"image repository {repo_only!r} is not in operator approved allowlist"
            )

        cli = self._resolve_docker_cli()
        res = self._runner.run(
            [cli, "image", "inspect", image_ref, "--format", "{{json .}}"],
            timeout_sec=self._command_timeout_sec,
            extra_env=self._endpoint_env(),
        )
        if res.timed_out or res.exit_code != 0:
            detail = (res.stderr or res.stdout).strip() or f"exit_code={res.exit_code}"
            raise UnsafeRuntimeConfigError(
                f"approved image {image_ref!r} not locally available (--pull=never): {detail[:200]}"
            )

        try:
            data = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeOperationError(f"malformed docker image inspect JSON: {exc}") from exc

        local_id = str(data.get("Id") or "")
        repo_digests = tuple(str(d) for d in (data.get("RepoDigests") or []))
        expected_digest = f"sha256:{digest_hex}"
        digest_matches = any(expected_digest in rd for rd in repo_digests) or (
            local_id == expected_digest
        )
        if not digest_matches:
            raise UnsafeRuntimeConfigError(
                f"local image digest mismatch for {image_ref}: repo_digests={repo_digests}"
            )

        return ApprovedImageRecord(
            requested_ref=image_ref,
            repository=repo_only,
            repo_digests=repo_digests,
            local_image_id=local_id,
            os_name=str(data.get("Os") or "unknown"),
            architecture=str(data.get("Architecture") or "unknown"),
        )

    def build_create_args(self, request: WorkloadLaunchRequest) -> tuple[str, ...]:
        """Construct hardened `docker create` argument vector without shell interpolation."""
        validate_launch_request_security(request)
        cli = self._resolve_docker_cli()
        container_name = build_container_name(
            request.run_id, request.workload_instance_id, request.instance_nonce
        )

        args: list[str] = [
            cli,
            "create",
            "--pull=never",
            "--name",
            container_name,
            "--label",
            "agentcontain.managed=true",
            "--label",
            f"agentcontain.run_id={request.run_id}",
            "--label",
            f"agentcontain.workload_id={request.workload_id.value}",
            "--label",
            f"agentcontain.workload_instance_id={request.workload_instance_id}",
            "--label",
            f"agentcontain.nonce={request.instance_nonce}",
            "--label",
            f"agentcontain.profile={request.profile.value}",
            "--user",
            request.container_user,
            "--memory",
            f"{request.memory_max_mb}m",
            "--pids-limit",
            str(request.pids_max),
            "--cpus",
            f"{request.cpu_quota_cores:g}",
        ]

        if request.swap_disabled:
            args.extend(["--memory-swap", f"{request.memory_max_mb}m"])

        if request.read_only_root:
            args.append("--read-only")

        args.extend(["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m"])  # noqa: S108

        if request.network_mode == NetworkMode.NONE:
            args.extend(["--network", "none"])
        elif request.network_mode == NetworkMode.ALLOWLIST_PROXY:
            if request.internal_network_name is None:
                raise UnsafeRuntimeConfigError(
                    "network_mode='allowlist_proxy' requires internal_network_name"
                )
            args.extend(["--network", request.internal_network_name])
        else:
            raise UnsafeRuntimeConfigError(
                f"unsupported network_mode for DockerAdapter: {request.network_mode!r}"
            )

        if request.drop_all_caps:
            args.extend(["--cap-drop", "ALL"])

        if request.no_new_privs:
            args.extend(["--security-opt", "no-new-privileges:true"])

        for mount in request.mounts:
            ro_suffix = ",readonly" if mount.mode.value == "ro" else ""
            args.extend(
                [
                    "--mount",
                    f"type=bind,source={mount.host_path.as_posix()},target={mount.container_path}{ro_suffix}",
                ]
            )

        args.append(request.image_ref)
        args.extend(request.command)

        argv = tuple(args)
        assert_safe_docker_args(argv)
        return argv

    def create_workload(self, request: WorkloadLaunchRequest) -> TrackedWorkload:
        """Create a stopped isolated container and track its exact identifier and labels."""
        argv = self.build_create_args(request)
        container_name = build_container_name(
            request.run_id, request.workload_instance_id, request.instance_nonce
        )
        res = self._runner.run(
            argv, timeout_sec=self._command_timeout_sec, extra_env=self._endpoint_env()
        )
        if res.timed_out or res.exit_code != 0:
            detail = (res.stderr or res.stdout).strip() or f"exit_code={res.exit_code}"
            raise RuntimeOperationError(f"docker create failed: {detail[:256]}")

        container_id = res.stdout.strip().splitlines()[0].strip() if res.stdout.strip() else ""
        if not container_id:
            raise RuntimeOperationError("docker create succeeded but returned empty container ID")

        nxt = validate_lifecycle_transition(
            WorkloadLifecycleState.PENDING, WorkloadLifecycleState.CREATED
        )
        return TrackedWorkload(
            run_id=request.run_id,
            workload_id=request.workload_id,
            workload_instance_id=request.workload_instance_id,
            instance_nonce=request.instance_nonce,
            container_name=container_name,
            container_id=container_id,
            image_ref=request.image_ref,
            state=nxt,
            labels={
                "agentcontain.managed": "true",
                "agentcontain.run_id": request.run_id,
                "agentcontain.workload_id": request.workload_id.value,
                "agentcontain.workload_instance_id": request.workload_instance_id,
                "agentcontain.nonce": request.instance_nonce,
            },
            created_at_utc=datetime.now(UTC),
        )

    def start_workload(self, handle: TrackedWorkload) -> TrackedWorkload:
        """Start a previously created container."""
        validate_lifecycle_transition(handle.state, WorkloadLifecycleState.RUNNING)
        target = handle.container_id or handle.container_name
        cli = self._resolve_docker_cli()
        res = self._runner.run(
            [cli, "start", target],
            timeout_sec=self._command_timeout_sec,
            extra_env=self._endpoint_env(),
        )
        if res.timed_out or res.exit_code != 0:
            detail = (res.stderr or res.stdout).strip() or f"exit_code={res.exit_code}"
            raise RuntimeOperationError(f"docker start failed: {detail[:256]}")
        return handle.model_copy(update={"state": WorkloadLifecycleState.RUNNING})

    def wait_workload(
        self,
        handle: TrackedWorkload,
        timeout_sec: int,
    ) -> tuple[TrackedWorkload, WorkloadExecutionOutcome]:
        """Wait up to timeout_sec for container completion, killing container if wait times out."""
        cli = self._resolve_docker_cli()
        target = handle.container_id or handle.container_name
        env = self._endpoint_env()
        start = time.monotonic()

        wait_res = self._runner.run(
            [cli, "wait", target],
            timeout_sec=float(timeout_sec) + 1.0,
            extra_env=env,
        )
        elapsed_ms = round((time.monotonic() - start) * 1000.0, 3)

        timed_out = wait_res.timed_out
        exit_code: int | None = None
        if not timed_out and wait_res.exit_code == 0 and wait_res.stdout.strip():
            try:
                exit_code = int(wait_res.stdout.strip().splitlines()[0])
            except ValueError:
                exit_code = None

        if timed_out:
            handle = handle.model_copy(
                update={
                    "state": validate_lifecycle_transition(
                        handle.state, WorkloadLifecycleState.TIMED_OUT
                    )
                }
            )
            kill_res = self._runner.run([cli, "kill", target], timeout_sec=5.0, extra_env=env)
            if kill_res.timed_out or kill_res.exit_code != 0:
                self._runner.run([cli, "stop", "-t", "1", target], timeout_sec=5.0, extra_env=env)
        elif wait_res.exit_code == 0:
            handle = handle.model_copy(
                update={
                    "state": validate_lifecycle_transition(
                        handle.state, WorkloadLifecycleState.EXITED
                    )
                }
            )
        else:
            handle = handle.model_copy(
                update={
                    "state": validate_lifecycle_transition(
                        handle.state, WorkloadLifecycleState.ERROR
                    )
                }
            )

        logs_res = self._runner.run([cli, "logs", target], timeout_sec=5.0, extra_env=env)
        oom_killed = False
        try:
            insp = self.inspect_workload(handle)
            oom_killed = insp.oom_killed
            if exit_code is None and not timed_out:
                exit_code = insp.exit_code
        except RuntimeOperationError:
            pass

        outcome = WorkloadExecutionOutcome(
            run_id=handle.run_id,
            workload_instance_id=handle.workload_instance_id,
            container_name=handle.container_name,
            container_id=handle.container_id,
            exit_code=exit_code,
            timed_out=timed_out,
            stdout=logs_res.stdout,
            stderr=logs_res.stderr,
            stdout_truncated=logs_res.stdout_truncated,
            stderr_truncated=logs_res.stderr_truncated,
            duration_ms=elapsed_ms,
            oom_killed=oom_killed,
        )
        return handle, outcome

    def inspect_workload(self, handle: TrackedWorkload) -> RuntimeInspection:
        """Inspect container configuration and explicitly exclude `Config.Env`."""
        cli = self._resolve_docker_cli()
        target = handle.container_id or handle.container_name
        res = self._runner.run(
            [cli, "inspect", target],
            timeout_sec=self._command_timeout_sec,
            extra_env=self._endpoint_env(),
        )
        if res.timed_out or res.exit_code != 0:
            detail = (res.stderr or res.stdout).strip() or f"exit_code={res.exit_code}"
            raise RuntimeOperationError(f"docker inspect failed: {detail[:256]}")

        try:
            parsed = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeOperationError(f"docker inspect produced invalid JSON: {exc}") from exc

        if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
            raise RuntimeOperationError("docker inspect returned unexpected structure")

        item = parsed[0]
        state = item.get("State") or {}
        host_cfg = item.get("HostConfig") or {}
        cfg = item.get("Config") or {}
        mounts = item.get("Mounts") or []

        # Intentionally never inspect or retain cfg.get("Env")
        raw_labels = cfg.get("Labels") or {}
        labels = {str(k): str(v) for k, v in raw_labels.items()}

        return RuntimeInspection(
            container_id=str(item.get("Id") or handle.container_id or ""),
            container_name=str(item.get("Name") or handle.container_name).lstrip("/"),
            image=str(cfg.get("Image") or handle.image_ref),
            image_id=str(item.get("Image") or ""),
            status=str(state.get("Status") or "unknown"),
            running=bool(state.get("Running", False)),
            exit_code=int(state.get("ExitCode", -1)),
            oom_killed=bool(state.get("OOMKilled", False)),
            network_mode=str(host_cfg.get("NetworkMode") or "unknown"),
            readonly_rootfs=bool(host_cfg.get("ReadonlyRootfs", False)),
            memory_bytes=int(host_cfg.get("Memory") or 0),
            memory_swap_bytes=int(host_cfg.get("MemorySwap") or 0),
            pids_limit=int(host_cfg.get("PidsLimit") or 0),
            nano_cpus=int(host_cfg.get("NanoCpus") or 0),
            cap_drop=tuple(str(c) for c in (host_cfg.get("CapDrop") or [])),
            cap_add=tuple(str(c) for c in (host_cfg.get("CapAdd") or [])),
            security_opt=tuple(str(s) for s in (host_cfg.get("SecurityOpt") or [])),
            privileged=bool(host_cfg.get("Privileged", False)),
            pid_mode=str(host_cfg.get("PidMode") or ""),
            ipc_mode=str(host_cfg.get("IpcMode") or ""),
            user=str(cfg.get("User") or ""),
            mount_destinations=tuple(
                f"{m.get('Destination', '')}:{'rw' if m.get('RW', False) else 'ro'}"
                for m in mounts
                if isinstance(m, dict)
            ),
            labels=labels,
            inspected_at_utc=datetime.now(UTC),
        )

    def inspect_live_pid(self, handle: TrackedWorkload) -> int | None:
        """Return host PID (>1) for a currently running owned container, else None."""
        cli = self._resolve_docker_cli()
        target = handle.container_id or handle.container_name
        res = self._runner.run(
            [cli, "inspect", "--format", "{{.State.Running}}|{{.State.Pid}}", target],
            timeout_sec=3.0,
            extra_env=self._endpoint_env(),
        )
        if res.timed_out or res.exit_code != 0:
            return None
        line = res.stdout.strip().splitlines()[0] if res.stdout.strip() else ""
        if "|" not in line:
            return None
        running_str, pid_str = line.split("|", 1)
        if running_str.strip().lower() != "true":
            return None
        try:
            pid = int(pid_str.strip())
        except ValueError:
            return None
        return pid if pid > 1 else None

    def stop_workload(self, handle: TrackedWorkload, grace_sec: int = 2) -> TrackedWorkload:
        """Stop a running or timed-out container."""
        target = handle.container_id or handle.container_name
        cli = self._resolve_docker_cli()
        nxt = validate_lifecycle_transition(handle.state, WorkloadLifecycleState.STOPPED)
        res = self._runner.run(
            [cli, "stop", "-t", str(grace_sec), target],
            timeout_sec=float(grace_sec) + 5.0,
            extra_env=self._endpoint_env(),
        )
        if res.timed_out or res.exit_code != 0:
            detail = (res.stderr or res.stdout).strip() or f"exit_code={res.exit_code}"
            raise RuntimeOperationError(f"docker stop failed for {target}: {detail[:256]}")
        return handle.model_copy(update={"state": nxt})

    def remove_workload(
        self, handle: TrackedWorkload
    ) -> tuple[TrackedWorkload, CleanupVerification]:
        """Remove ONLY the exact tracked container and independently verify its absence."""
        cli = self._resolve_docker_cli()
        target = handle.container_id or handle.container_name
        rm_res = self._runner.run(
            [cli, "rm", "-f", target],
            timeout_sec=self._command_timeout_sec,
            extra_env=self._endpoint_env(),
        )
        rm_error: str | None = None
        if rm_res.timed_out or rm_res.exit_code != 0:
            rm_error = (rm_res.stderr or rm_res.stdout).strip() or f"exit_code={rm_res.exit_code}"

        verification = self.verify_cleanup(
            handle.run_id,
            handle.workload_instance_id,
            instance_nonce=handle.instance_nonce or None,
            prior_error=rm_error,
            expected_container=target,
        )
        new_state = (
            WorkloadLifecycleState.REMOVED
            if verification.removed_confirmed
            else WorkloadLifecycleState.CLEANUP_FAILED
        )
        if new_state in _DOCKER_FALLBACK_TERMINAL_STATES or handle.state != new_state:
            validate_lifecycle_transition(handle.state, new_state)
        return handle.model_copy(update={"state": new_state}), verification

    def verify_cleanup(
        self,
        run_id: str,
        workload_instance_id: str,
        *,
        instance_nonce: str | None = None,
        attempt_orphan_rm: bool = False,
        prior_error: str | None = None,
        expected_container: str | None = None,
    ) -> CleanupVerification:
        """Query Docker by exact ownership labels to prove owned containers are gone."""
        cli = self._resolve_docker_cli()
        env = self._endpoint_env()
        docker_cmd = (
            "docker"
            if (self._endpoint is not None and self._endpoint.expected_mode.value == "rootless")
            else "sudo docker"
        )

        def _query_owned() -> tuple[tuple[str, ...] | None, str | None]:
            cmd = [
                cli,
                "ps",
                "-a",
                "--no-trunc",
                "--filter",
                f"label=agentcontain.run_id={run_id}",
                "--filter",
                f"label=agentcontain.workload_instance_id={workload_instance_id}",
            ]
            if instance_nonce:
                cmd.extend(["--filter", f"label=agentcontain.nonce={instance_nonce}"])
            cmd.extend(["--format", "{{.ID}}"])
            ps_res = self._runner.run(cmd, timeout_sec=self._command_timeout_sec, extra_env=env)
            if ps_res.timed_out or ps_res.exit_code != 0:
                err = (ps_res.stderr or ps_res.stdout).strip() or "docker ps verification failed"
                return None, err
            return tuple(line.strip() for line in ps_res.stdout.splitlines() if line.strip()), None

        remaining, ps_err = _query_owned()
        if ps_err is not None or remaining is None:
            fallback_target = expected_container or build_container_name(
                run_id, workload_instance_id, instance_nonce or ""
            )
            return CleanupVerification(
                run_id=run_id,
                workload_instance_id=workload_instance_id,
                attempted=True,
                removed_confirmed=False,
                remaining_resources=(fallback_target,),
                operator_instructions=f"{docker_cmd} rm -f {fallback_target}",
                error=f"{prior_error}; {ps_err}" if prior_error else ps_err,
            )

        if remaining and attempt_orphan_rm and instance_nonce:
            # Safe targeted cleanup ONLY of containers carrying this run's exact nonce label.
            rm_errors: list[str] = []
            for cid in remaining:
                rm_orphan = self._runner.run(
                    [cli, "rm", "-f", cid],
                    timeout_sec=self._command_timeout_sec,
                    extra_env=env,
                )
                if rm_orphan.timed_out or rm_orphan.exit_code != 0:
                    rm_errors.append(
                        (rm_orphan.stderr or rm_orphan.stdout).strip() or f"rm failed for {cid}"
                    )
            if rm_errors and not prior_error:
                prior_error = "; ".join(rm_errors)
            remaining, ps_err = _query_owned()
            if ps_err is not None or remaining is None:
                fallback_target = expected_container or build_container_name(
                    run_id, workload_instance_id, instance_nonce
                )
                return CleanupVerification(
                    run_id=run_id,
                    workload_instance_id=workload_instance_id,
                    attempted=True,
                    removed_confirmed=False,
                    remaining_resources=(fallback_target,),
                    operator_instructions=f"{docker_cmd} rm -f {fallback_target}",
                    error=ps_err or prior_error,
                )

        if remaining or prior_error is not None:
            fallback = expected_container or build_container_name(
                run_id, workload_instance_id, instance_nonce or ""
            )
            instr = (
                f"{docker_cmd} rm -f {' '.join(remaining)}"
                if remaining
                else f"{docker_cmd} rm -f {fallback}"
            )
            return CleanupVerification(
                run_id=run_id,
                workload_instance_id=workload_instance_id,
                attempted=True,
                removed_confirmed=False,
                remaining_resources=remaining,
                operator_instructions=instr,
                error=prior_error,
            )

        return CleanupVerification(
            run_id=run_id,
            workload_instance_id=workload_instance_id,
            attempted=True,
            removed_confirmed=True,
            remaining_resources=(),
        )


_DOCKER_FALLBACK_TERMINAL_STATES = frozenset(
    {WorkloadLifecycleState.REMOVED, WorkloadLifecycleState.CLEANUP_FAILED}
)


def extract_claimed_config(request: WorkloadLaunchRequest) -> dict[str, str | int | float | bool]:
    """Summarize launch parameters as claimed runtime configuration (not enforcement proof)."""
    return {
        "adapter": "docker",
        "profile": request.profile.value,
        "network_mode": request.network_mode.value,
        "read_only_root": request.read_only_root,
        "memory_max_mb": request.memory_max_mb,
        "swap_disabled": request.swap_disabled,
        "pids_max": request.pids_max,
        "cpu_quota_cores": request.cpu_quota_cores,
        "wall_timeout_sec": request.wall_timeout_sec,
        "container_user": request.container_user,
        "drop_all_caps": request.drop_all_caps,
        "no_new_privs": request.no_new_privs,
    }
