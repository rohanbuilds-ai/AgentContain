"""Validated local Docker Unix socket endpoint selection (never remote TCP/HTTP/SSH)."""

from __future__ import annotations

import os
import stat
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, StrictStr

_REJECTED_SCHEMES: frozenset[str] = frozenset({"tcp", "http", "https", "ssh", "fd"})
_FORBIDDEN_ENDPOINT_TOKENS: tuple[str, ...] = ("\x00", "\n", "\r", "?", "#")


class RuntimeMode(StrEnum):
    """Execution privilege mode of the selected local Docker daemon."""

    ROOTLESS = "rootless"
    ROOTFUL = "rootful"
    UNKNOWN = "unknown"


class RuntimeEndpointError(ValueError):
    """Raised when a Docker endpoint violates local Unix socket or ownership rules."""


def _posix_uid() -> int:
    getuid_fn = getattr(os, "getuid", None)
    if getuid_fn is None:
        raise RuntimeEndpointError("UID resolution requires POSIX operating system")
    return int(getuid_fn())


class ValidatedDockerEndpoint(BaseModel):
    """Verified local Unix socket endpoint bound across capability, lifecycle, and evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    docker_host_uri: StrictStr
    socket_path: StrictStr
    expected_mode: RuntimeMode
    owner_uid: StrictInt | None = None
    verified_on_disk: StrictBool = False


def validate_docker_binary_path(docker_binary: str) -> str:
    """Reject empty, NUL-containing, or whitespace-injected Docker binary paths."""
    if not docker_binary or any(ch in docker_binary for ch in ("\x00", "\n", "\r")):
        raise RuntimeEndpointError("invalid docker binary path")
    candidate = Path(docker_binary)
    if candidate.is_symlink():
        # Note: standard Linux distros may symlink CLI binaries only in /usr/bin, so don't reject
        # system CLI symlinks blindly; reject relative traversal components instead.
        pass
    if ".." in candidate.parts:
        raise RuntimeEndpointError("docker binary path cannot contain parent traversal '..'")
    return docker_binary


def validate_docker_endpoint_uri(
    endpoint_uri: str,
    *,
    expected_mode: RuntimeMode | None = None,
    verify_socket: bool = True,
    expected_uid: int | None = None,
) -> ValidatedDockerEndpoint:
    """Validate an explicit local `unix://` Docker endpoint, rejecting remote/TCP/SSH URIs."""
    cleaned = endpoint_uri.strip()
    if not cleaned or any(tok in cleaned for tok in _FORBIDDEN_ENDPOINT_TOKENS):
        raise RuntimeEndpointError("Docker endpoint URI must be a clean non-empty string")

    if "://" not in cleaned:
        raise RuntimeEndpointError(
            f"Docker endpoint must use explicit unix:// scheme, got {cleaned!r}"
        )

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme in _REJECTED_SCHEMES or scheme != "unix":
        raise RuntimeEndpointError(
            f"remote or unsupported Docker endpoint scheme {scheme!r} rejected; "
            "only local unix:// sockets are permitted"
        )
    if parsed.netloc:
        raise RuntimeEndpointError(
            f"unix:// Docker endpoint cannot specify a network host ({parsed.netloc!r})"
        )

    sock_str = parsed.path
    if not sock_str.startswith("/") or ".." in Path(sock_str).parts:
        raise RuntimeEndpointError(f"invalid local Unix socket path: {sock_str!r}")

    sock_path = Path(sock_str)
    mode = expected_mode or (
        RuntimeMode.ROOTFUL if sock_str == "/var/run/docker.sock" else RuntimeMode.ROOTLESS
    )

    owner_uid: int | None = None
    verified = False
    if verify_socket:
        if os.name != "posix":
            raise RuntimeEndpointError("local Unix Docker sockets require a POSIX Linux host")
        try:
            st = os.lstat(sock_path)
        except OSError as exc:
            raise RuntimeEndpointError(
                f"Docker Unix socket is not accessible at {sock_str!r}: {exc}"
            ) from exc

        if stat.S_ISLNK(st.st_mode):
            raise RuntimeEndpointError(f"Docker socket path must not be a symlink: {sock_str!r}")
        if not stat.S_ISSOCK(st.st_mode):
            raise RuntimeEndpointError(f"Docker endpoint is not a Unix socket: {sock_str!r}")

        owner_uid = st.st_uid
        current_uid = _posix_uid()
        if mode == RuntimeMode.ROOTLESS:
            target_uid = current_uid if expected_uid is None else expected_uid
            if st.st_uid != target_uid:
                raise RuntimeEndpointError(
                    f"rootless Docker socket {sock_str!r} owned by UID {st.st_uid}, "
                    f"expected UID {target_uid}"
                )

        if not os.access(sock_path, os.R_OK | os.W_OK):
            raise RuntimeEndpointError(
                f"insufficient permissions on Docker socket {sock_str!r} (uid={current_uid})"
            )
        verified = True

    return ValidatedDockerEndpoint(
        docker_host_uri=f"unix://{sock_str}",
        socket_path=sock_str,
        expected_mode=mode,
        owner_uid=owner_uid,
        verified_on_disk=verified,
    )


def default_rootless_socket_path() -> Path | None:
    """Return expected rootless user Docker socket path on POSIX systems."""
    if os.name != "posix":
        return None
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime.startswith("/"):
        return Path(xdg_runtime) / "docker.sock"
    return Path(f"/run/user/{_posix_uid()}/docker.sock")


def resolve_operator_docker_endpoint(
    *,
    operator_endpoint: str | None = None,
    prefer_rootless: bool = True,
    verify_socket: bool = True,
) -> ValidatedDockerEndpoint | None:
    """Resolve and validate local Docker endpoint from trusted operator config only.

    Rejects remote `DOCKER_HOST` / `AGENTCONTAIN_DOCKER_HOST` URIs instead of ignoring them
    or silently falling back to `/var/run/docker.sock`.
    """
    env_docker_host = os.environ.get("DOCKER_HOST", "").strip()
    if env_docker_host:
        # Never blindly inherit remote DOCKER_HOST; validate explicitly even if overridden.
        validate_docker_endpoint_uri(env_docker_host, verify_socket=False)

    explicit = (
        operator_endpoint.strip()
        if operator_endpoint is not None
        else os.environ.get("AGENTCONTAIN_DOCKER_HOST", "").strip()
    )
    if explicit:
        return validate_docker_endpoint_uri(explicit, verify_socket=verify_socket)

    if env_docker_host:
        return validate_docker_endpoint_uri(env_docker_host, verify_socket=verify_socket)

    if os.name != "posix":
        return None

    if prefer_rootless:
        rootless_sock = default_rootless_socket_path()
        if rootless_sock is not None and (rootless_sock.exists() or rootless_sock.is_symlink()):
            return validate_docker_endpoint_uri(
                f"unix://{rootless_sock.as_posix()}",
                expected_mode=RuntimeMode.ROOTLESS,
                verify_socket=verify_socket,
            )
        return None

    return None
