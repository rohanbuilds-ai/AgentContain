"""Bounded, shell-free subprocess execution with strict timeouts and output limits."""

from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

DEFAULT_MAX_OUTPUT_BYTES = 65_536
HARD_MAX_OUTPUT_BYTES = 1_048_576
DEFAULT_TIMEOUT_SEC = 10.0

_SAFE_INHERITED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TZ",
        "USER",
        "LOGNAME",
        "SYSTEMROOT",
        "WINDIR",
    }
)


class SubprocessValidationError(ValueError):
    """Raised when subprocess arguments or bounds violate safety constraints."""


@dataclass(frozen=True)
class SubprocessResult:
    """Bounded outcome of a non-shell subprocess invocation."""

    args: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    timed_out: bool
    duration_ms: float


class CommandRunner(Protocol):
    """Callable protocol for executing bounded non-shell argument vectors."""

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        extra_env: Mapping[str, str] | None = None,
    ) -> SubprocessResult: ...


def build_sanitized_env(extra_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a minimal allowlisted environment map avoiding credential inheritance."""
    env: dict[str, str] = {}
    for key in _SAFE_INHERITED_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("LC_ALL", "C.UTF-8")
    if extra_env:
        for key, val in extra_env.items():
            if "\x00" in key or "\x00" in val:
                raise SubprocessValidationError("environment variables cannot contain NUL bytes")
            env[key] = val
    return env


def _read_stream_bounded(stream: object, max_bytes: int, sink: list[bytes | bool]) -> None:
    """Read up to max_bytes from a binary pipe while draining remainder safely."""
    chunks: list[bytes] = []
    total = 0
    truncated = False
    read_fn = getattr(stream, "read", None)
    if read_fn is None:
        sink.extend([b"", False])
        return
    try:
        while True:
            chunk = read_fn(4096)
            if not chunk:
                break
            remaining = max_bytes - total
            if remaining > 0:
                take = chunk[:remaining]
                chunks.append(take)
                total += len(take)
                if len(chunk) > len(take):
                    truncated = True
            else:
                truncated = True
    finally:
        close_fn = getattr(stream, "close", None)
        if close_fn is not None:
            close_fn()
    sink.extend([b"".join(chunks), truncated])


class BoundedSubprocessRunner:
    """Executes subprocesses directly via execve/CreateProcess without shell interpolation."""

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        extra_env: Mapping[str, str] | None = None,
    ) -> SubprocessResult:
        """Execute an argument vector with hard timeout and bounded stdout/stderr."""
        if not args:
            raise SubprocessValidationError("subprocess args must be non-empty")
        argv = tuple(args)
        for item in argv:
            if not isinstance(item, str) or not item or "\x00" in item:
                raise SubprocessValidationError("every subprocess argument must be non-empty str")

        if timeout_sec <= 0.0 or timeout_sec > 3600.0:
            raise SubprocessValidationError("timeout_sec must be in (0.0, 3600.0]")
        if max_output_bytes <= 0 or max_output_bytes > HARD_MAX_OUTPUT_BYTES:
            raise SubprocessValidationError(
                f"max_output_bytes must be in [1, {HARD_MAX_OUTPUT_BYTES}]"
            )

        env = build_sanitized_env(extra_env)
        start = time.monotonic()

        proc = subprocess.Popen(  # noqa: S603
            list(argv),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

        stdout_bucket: list[bytes | bool] = []
        stderr_bucket: list[bytes | bool] = []
        t_out = threading.Thread(
            target=_read_stream_bounded,
            args=(proc.stdout, max_output_bytes, stdout_bucket),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_read_stream_bounded,
            args=(proc.stderr, max_output_bytes, stderr_bucket),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        timed_out = False
        exit_code: int | None
        try:
            exit_code = proc.wait(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            proc.wait(timeout=5.0)
            exit_code = proc.returncode
        finally:
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

        duration_ms = round((time.monotonic() - start) * 1000.0, 3)
        raw_out = stdout_bucket[0] if stdout_bucket and isinstance(stdout_bucket[0], bytes) else b""
        out_trunc = bool(stdout_bucket[1]) if len(stdout_bucket) > 1 else False
        raw_err = stderr_bucket[0] if stderr_bucket and isinstance(stderr_bucket[0], bytes) else b""
        err_trunc = bool(stderr_bucket[1]) if len(stderr_bucket) > 1 else False

        return SubprocessResult(
            args=argv,
            exit_code=exit_code,
            stdout=raw_out.decode("utf-8", errors="replace"),
            stderr=raw_err.decode("utf-8", errors="replace"),
            stdout_truncated=out_trunc,
            stderr_truncated=err_trunc,
            timed_out=timed_out,
            duration_ms=duration_ms,
        )
