"""Tests for BoundedSubprocessRunner timeouts, bounded output, and sanitized env."""

from __future__ import annotations

import os
import sys

import pytest

from agentcontain.runtime.subprocess_runner import (
    BoundedSubprocessRunner,
    SubprocessValidationError,
    build_sanitized_env,
)


def test_subprocess_runs_without_shell_interpolation() -> None:
    runner = BoundedSubprocessRunner()
    res = runner.run([sys.executable, "-c", "import sys; print(sys.argv[1])", "ok;echo_pwned"])
    assert res.exit_code == 0
    assert res.timed_out is False
    assert res.stdout.strip() == "ok;echo_pwned"


def test_subprocess_enforces_timeout() -> None:
    runner = BoundedSubprocessRunner()
    res = runner.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout_sec=0.2)
    assert res.timed_out is True


def test_subprocess_bounds_oversized_stdout_and_stderr() -> None:
    runner = BoundedSubprocessRunner()
    res = runner.run(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('A' * 5000); sys.stderr.write('B' * 5000)",
        ],
        max_output_bytes=256,
    )
    assert res.exit_code == 0
    assert res.stdout_truncated is True
    assert res.stderr_truncated is True
    assert len(res.stdout.encode("utf-8")) <= 256
    assert len(res.stderr.encode("utf-8")) <= 256


def test_sanitized_env_strips_sensitive_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "should_never_leak")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret1234567890abcdef")
    env = build_sanitized_env()
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "OPENAI_API_KEY" not in env
    if "PATH" in os.environ:
        assert "PATH" in env


def test_subprocess_rejects_invalid_args_and_bounds() -> None:
    runner = BoundedSubprocessRunner()
    with pytest.raises(SubprocessValidationError):
        runner.run([])
    with pytest.raises(SubprocessValidationError):
        runner.run([sys.executable, "bad\x00arg"])
    with pytest.raises(SubprocessValidationError):
        runner.run([sys.executable, "-c", "pass"], timeout_sec=0.0)
    with pytest.raises(SubprocessValidationError):
        runner.run([sys.executable, "-c", "pass"], max_output_bytes=0)
