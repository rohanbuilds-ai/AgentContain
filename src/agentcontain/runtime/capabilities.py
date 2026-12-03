"""Read-only host and Docker runtime capability discovery (never uses sudo)."""

from __future__ import annotations

import json
import platform
import shutil
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr

from agentcontain.runtime.endpoints import (
    RuntimeEndpointError,
    RuntimeMode,
    ValidatedDockerEndpoint,
    default_rootless_socket_path,
    resolve_operator_docker_endpoint,
)
from agentcontain.runtime.subprocess_runner import BoundedSubprocessRunner, CommandRunner


class DockerCapabilityReport(BaseModel):
    """Discovered host and Docker daemon capabilities and limitations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    docker_cli_present: StrictBool
    docker_cli_path: StrictStr | None = None
    docker_cli_version: StrictStr | None = None
    runtime_mode: RuntimeMode = RuntimeMode.UNKNOWN
    docker_endpoint: StrictStr | None = None
    socket_owner_uid: int | None = None
    active_context: StrictStr | None = None
    daemon_reachable: StrictBool
    permission_denied: StrictBool
    daemon_error: StrictStr | None = None
    server_version: StrictStr | None = None
    cgroup_driver: StrictStr | None = None
    cgroup_version: StrictStr | None = None
    security_options: tuple[StrictStr, ...] = Field(default_factory=tuple)
    seccomp_supported: StrictBool = False
    apparmor_active: StrictBool = False
    rootless: StrictBool = False
    host_os: StrictStr
    kernel_release: StrictStr
    cgroup_fs_type: StrictStr
    cgroup_controllers: tuple[StrictStr, ...] = Field(default_factory=tuple)
    delegated_user_controllers: tuple[StrictStr, ...] = Field(default_factory=tuple)
    local_image_digests: tuple[StrictStr, ...] = Field(default_factory=tuple)
    ready_for_live_execution: StrictBool
    limitations: tuple[StrictStr, ...] = Field(default_factory=tuple)


def _read_linux_host_metadata() -> tuple[str, str, tuple[str, ...], tuple[str, ...], bool]:
    """Read safe kernel/cgroup/AppArmor metadata without elevating privileges."""
    import os

    os_name = f"{platform.system()} {platform.release()}"
    cgroup_fs = "unknown"
    controllers: tuple[str, ...] = ()
    delegated: tuple[str, ...] = ()
    apparmor_active = False

    os_release = Path("/etc/os-release")
    if os_release.is_file():
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_name = line.split("=", 1)[1].strip().strip('"')
                break

    ctrl_file = Path("/sys/fs/cgroup/cgroup.controllers")
    if ctrl_file.is_file():
        cgroup_fs = "cgroup2fs"
        raw = ctrl_file.read_text(encoding="utf-8", errors="replace").strip()
        controllers = tuple(raw.split()) if raw else ()
    elif Path("/sys/fs/cgroup/memory").is_dir():
        cgroup_fs = "cgroup1"

    if hasattr(os, "getuid"):
        user_ctrl = Path(f"/sys/fs/cgroup/user.slice/user-{os.getuid()}.slice/cgroup.controllers")
        if user_ctrl.is_file():
            raw_del = user_ctrl.read_text(encoding="utf-8", errors="replace").strip()
            delegated = tuple(raw_del.split()) if raw_del else ()

    apparmor_param = Path("/sys/module/apparmor/parameters/enabled")
    if apparmor_param.is_file():
        flag = apparmor_param.read_text(encoding="utf-8", errors="replace").strip().upper()
        apparmor_active = flag == "Y"

    return os_name, cgroup_fs, controllers, delegated, apparmor_active


def _classify_daemon_failure(stderr: str, timed_out: bool) -> tuple[bool, str]:
    if timed_out:
        return False, "docker daemon query timed out"
    lower = stderr.lower()
    if "permission denied" in lower:
        return True, (
            "permission denied connecting to Docker daemon socket; "
            "explicitly authorized operator invocation is required (no automatic sudo)"
        )
    if "cannot connect" in lower or "is the docker daemon running" in lower:
        return False, "docker daemon is not reachable"
    cleaned = stderr.strip().splitlines()[0] if stderr.strip() else "unknown docker error"
    return False, cleaned[:256]


def discover_docker_capabilities(
    runner: CommandRunner | None = None,
    *,
    docker_binary: str | None = None,
    endpoint: ValidatedDockerEndpoint | None = None,
    operator_endpoint: str | None = None,
    verify_socket: bool = True,
) -> DockerCapabilityReport:
    """Inspect Docker CLI, local Unix endpoint access, security options, and host cgroups."""
    cmd_runner = runner or BoundedSubprocessRunner()
    host_os, cgroup_fs, controllers, delegated, kernel_apparmor = _read_linux_host_metadata()
    kernel_release = platform.release()

    cli_path = docker_binary if docker_binary is not None else shutil.which("docker")
    limitations: list[str] = []
    if platform.system() == "Linux" and not kernel_apparmor:
        limitations.append("AppArmor is inactive on kernel; LSM profile enforcement unavailable")
    if platform.system() != "Linux":
        limitations.append(
            f"Host OS is {platform.system()}; Linux cgroup/namespace container probes require Linux"
        )

    if not cli_path:
        limitations.append("docker CLI not found in PATH")
        return DockerCapabilityReport(
            docker_cli_present=False,
            daemon_reachable=False,
            permission_denied=False,
            daemon_error="docker CLI not installed",
            host_os=host_os,
            kernel_release=kernel_release,
            cgroup_fs_type=cgroup_fs,
            cgroup_controllers=controllers,
            delegated_user_controllers=delegated,
            apparmor_active=kernel_apparmor,
            ready_for_live_execution=False,
            limitations=tuple(limitations),
        )

    resolved_endpoint: ValidatedDockerEndpoint | None = endpoint
    if resolved_endpoint is None and runner is None:
        try:
            resolved_endpoint = resolve_operator_docker_endpoint(
                operator_endpoint=operator_endpoint,
                prefer_rootless=True,
                verify_socket=verify_socket,
            )
        except RuntimeEndpointError as exc:
            limitations.append(str(exc))
            return DockerCapabilityReport(
                docker_cli_present=True,
                docker_cli_path=cli_path,
                daemon_reachable=False,
                permission_denied="permission" in str(exc).lower(),
                daemon_error=str(exc)[:256],
                host_os=host_os,
                kernel_release=kernel_release,
                cgroup_fs_type=cgroup_fs,
                cgroup_controllers=controllers,
                delegated_user_controllers=delegated,
                apparmor_active=kernel_apparmor,
                ready_for_live_execution=False,
                limitations=tuple(limitations),
            )

        if resolved_endpoint is None and platform.system() == "Linux":
            expected_rootless = default_rootless_socket_path()
            sock_hint = (
                str(expected_rootless) if expected_rootless else "/run/user/<uid>/docker.sock"
            )
            err = f"rootless Docker socket not present at {sock_hint} and no fallback allowed"
            limitations.append(err)
            return DockerCapabilityReport(
                docker_cli_present=True,
                docker_cli_path=cli_path,
                runtime_mode=RuntimeMode.ROOTLESS,
                docker_endpoint=f"unix://{sock_hint}",
                daemon_reachable=False,
                permission_denied=False,
                daemon_error=err,
                host_os=host_os,
                kernel_release=kernel_release,
                cgroup_fs_type=cgroup_fs,
                cgroup_controllers=controllers,
                delegated_user_controllers=delegated,
                apparmor_active=kernel_apparmor,
                ready_for_live_execution=False,
                limitations=tuple(limitations),
            )

    extra_env = {"DOCKER_HOST": resolved_endpoint.docker_host_uri} if resolved_endpoint else None
    endpoint_uri = resolved_endpoint.docker_host_uri if resolved_endpoint else None
    socket_uid = resolved_endpoint.owner_uid if resolved_endpoint else None

    cli_ver: str | None = None
    try:
        ver_res = cmd_runner.run(
            [cli_path, "version", "--format", "{{.Client.Version}}"],
            extra_env=extra_env,
        )
        if ver_res.exit_code == 0 and ver_res.stdout.strip():
            cli_ver = ver_res.stdout.strip().splitlines()[0][:64]
    except OSError as exc:
        limitations.append(f"failed invoking docker CLI: {exc}")

    try:
        info_res = cmd_runner.run(
            [cli_path, "info", "--format", "{{json .}}"],
            timeout_sec=10.0,
            extra_env=extra_env,
        )
    except OSError as exc:
        limitations.append(f"failed executing docker info: {exc}")
        return DockerCapabilityReport(
            docker_cli_present=True,
            docker_cli_path=cli_path,
            docker_cli_version=cli_ver,
            docker_endpoint=endpoint_uri,
            socket_owner_uid=socket_uid,
            daemon_reachable=False,
            permission_denied=False,
            daemon_error=str(exc)[:256],
            host_os=host_os,
            kernel_release=kernel_release,
            cgroup_fs_type=cgroup_fs,
            cgroup_controllers=controllers,
            delegated_user_controllers=delegated,
            apparmor_active=kernel_apparmor,
            ready_for_live_execution=False,
            limitations=tuple(limitations),
        )

    if info_res.timed_out or info_res.exit_code != 0:
        perm_denied, err_msg = _classify_daemon_failure(info_res.stderr, info_res.timed_out)
        limitations.append(err_msg)
        return DockerCapabilityReport(
            docker_cli_present=True,
            docker_cli_path=cli_path,
            docker_cli_version=cli_ver,
            docker_endpoint=endpoint_uri,
            socket_owner_uid=socket_uid,
            daemon_reachable=False,
            permission_denied=perm_denied,
            daemon_error=err_msg,
            host_os=host_os,
            kernel_release=kernel_release,
            cgroup_fs_type=cgroup_fs,
            cgroup_controllers=controllers,
            delegated_user_controllers=delegated,
            apparmor_active=kernel_apparmor,
            ready_for_live_execution=False,
            limitations=tuple(limitations),
        )

    try:
        payload = json.loads(info_res.stdout)
    except json.JSONDecodeError as exc:
        limitations.append(f"invalid JSON from docker info: {exc}")
        return DockerCapabilityReport(
            docker_cli_present=True,
            docker_cli_path=cli_path,
            docker_cli_version=cli_ver,
            docker_endpoint=endpoint_uri,
            socket_owner_uid=socket_uid,
            daemon_reachable=False,
            permission_denied=False,
            daemon_error="malformed docker info JSON output",
            host_os=host_os,
            kernel_release=kernel_release,
            cgroup_fs_type=cgroup_fs,
            cgroup_controllers=controllers,
            delegated_user_controllers=delegated,
            apparmor_active=kernel_apparmor,
            ready_for_live_execution=False,
            limitations=tuple(limitations),
        )

    raw_sec_opts = payload.get("SecurityOptions") or []
    sec_opts = tuple(str(opt) for opt in raw_sec_opts)
    sec_lower = " ".join(sec_opts).lower()
    seccomp_ok = "seccomp" in sec_lower
    apparmor_ok = kernel_apparmor or ("apparmor" in sec_lower)
    is_rootless = bool(payload.get("Rootless", False)) or ("name=rootless" in sec_lower)
    detected_mode = RuntimeMode.ROOTLESS if is_rootless else RuntimeMode.ROOTFUL
    client_info = payload.get("ClientInfo") or {}
    active_ctx = str(client_info.get("Context") or "") or None
    if not seccomp_ok:
        limitations.append("seccomp not reported in Docker SecurityOptions")

    digests: tuple[str, ...] = ()
    img_res = cmd_runner.run(
        [cli_path, "images", "--digests", "--no-trunc", "--format", "{{.Repository}}@{{.Digest}}"],
        timeout_sec=10.0,
        extra_env=extra_env,
    )
    if img_res.exit_code == 0:
        parsed_digests = [
            line.strip()
            for line in img_res.stdout.splitlines()
            if "@sha256:" in line and "<none>" not in line
        ]
        digests = tuple(dict.fromkeys(parsed_digests))

    return DockerCapabilityReport(
        docker_cli_present=True,
        docker_cli_path=cli_path,
        docker_cli_version=cli_ver,
        runtime_mode=detected_mode,
        docker_endpoint=endpoint_uri,
        socket_owner_uid=socket_uid,
        active_context=active_ctx,
        daemon_reachable=True,
        permission_denied=False,
        server_version=str(payload.get("ServerVersion") or "") or None,
        cgroup_driver=str(payload.get("CgroupDriver") or "") or None,
        cgroup_version=str(payload.get("CgroupVersion") or "") or None,
        security_options=sec_opts,
        seccomp_supported=seccomp_ok,
        apparmor_active=apparmor_ok,
        rootless=is_rootless,
        host_os=host_os,
        kernel_release=kernel_release,
        cgroup_fs_type=cgroup_fs,
        cgroup_controllers=controllers,
        delegated_user_controllers=delegated,
        local_image_digests=digests,
        ready_for_live_execution=True,
        limitations=tuple(limitations),
    )
