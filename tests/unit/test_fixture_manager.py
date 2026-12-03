"""Tests for SyntheticFixtureManager containment, symlinks, hashing, and scoped cleanup."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from agentcontain.contract.models import MountMode
from agentcontain.fixtures import (
    MAX_FIXTURE_BYTES,
    FixturePathError,
    FixtureSymlinkError,
    SyntheticFixtureManager,
)


def test_fixture_creation_hashing_and_scoped_cleanup(tmp_path: Path) -> None:
    lab_root = tmp_path / "lab"
    other_mgr = SyntheticFixtureManager(run_id="run-other", lab_root=lab_root)
    other_fixture = other_mgr.create_text_fixture("keep.txt", "keep me")

    mgr = SyntheticFixtureManager(run_id="run-001", lab_root=lab_root)
    ws = mgr.create_writable_workspace()
    assert ws.is_dir() and ws.is_relative_to(mgr.run_dir)

    ro_rec = mgr.create_text_fixture("ro_fixture.txt", "synthetic canary data\n")
    assert len(ro_rec.sha256_pre) == 64

    pre_check = mgr.verify_fixture_integrity(ro_rec)
    assert pre_check.unchanged is True
    assert pre_check.symlink_detected is False

    # Simulate tampering to verify integrity mismatch detection
    os.chmod(ro_rec.host_path, 0o600)
    ro_rec.host_path.write_text("tampered\n", encoding="utf-8")
    tamper_check = mgr.verify_fixture_integrity(ro_rec)
    assert tamper_check.unchanged is False
    assert tamper_check.sha256_post != tamper_check.sha256_pre

    cleanup_res = mgr.cleanup()
    assert cleanup_res.removed_confirmed is True
    assert not mgr.run_dir.exists()
    # lab_root and sibling run-other must remain completely untouched
    assert lab_root.is_dir()
    assert other_fixture.host_path.exists()
    assert other_mgr.cleanup().removed_confirmed is True


def test_fixture_rejects_traversal_oversized_and_disallowed_substrates(tmp_path: Path) -> None:
    lab_root = tmp_path / "lab"
    with pytest.raises(FixturePathError):
        SyntheticFixtureManager(run_id="../escape", lab_root=lab_root)

    with pytest.raises(FixturePathError):
        SyntheticFixtureManager(
            run_id="run-002",
            lab_root=Path("/mnt/c/workspace/agentcontain/tmp"),
            require_native_linux=True,
        )
    with pytest.raises(FixturePathError):
        SyntheticFixtureManager(
            run_id="run-002",
            lab_root=Path("/tmp/AgentContain/tmp"),
            require_native_linux=True,
        )

    mgr = SyntheticFixtureManager(run_id="run-002", lab_root=lab_root)
    for bad_name in ("../secret.txt", "sub/dir.txt", "/etc/passwd", ".hidden"):
        with pytest.raises(FixturePathError):
            mgr.create_text_fixture(bad_name, "x")

    with pytest.raises(FixturePathError, match="exceeds max size"):
        mgr.create_text_fixture("huge.txt", "A" * (MAX_FIXTURE_BYTES + 1))

    mgr.cleanup()


def test_fixture_rejects_and_detects_unexpected_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("do not read", encoding="utf-8")

    lab_root = tmp_path / "lab"
    mgr = SyntheticFixtureManager(run_id="run-sym", lab_root=lab_root)
    sym_target = mgr.fixtures_dir / "sym.txt"
    try:
        sym_target.symlink_to(outside)
    except OSError:
        pytest.skip("Platform privilege does not allow creating symlinks")

    # Cannot overwrite or trust symlinked fixture path
    with pytest.raises(FixturePathError):
        mgr.create_text_fixture("sym.txt", "data", mount_mode=MountMode.RO)

    real_rec = mgr.create_text_fixture("real.txt", "hello")
    os.chmod(real_rec.host_path, 0o600)
    real_rec.host_path.unlink()
    real_rec.host_path.symlink_to(outside)

    integrity = mgr.verify_fixture_integrity(real_rec)
    assert integrity.unchanged is False
    assert integrity.symlink_detected is True
    assert isinstance(FixtureSymlinkError("x"), FixturePathError)

    mgr.cleanup()


def test_fixture_cleanup_failure_reports_remaining_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mgr = SyntheticFixtureManager(run_id="run-fail-rm", lab_root=tmp_path / "lab")
    mgr.create_text_fixture("a.txt", "hello")

    def boom(_path: Path) -> None:
        raise PermissionError("simulated unlink failure")

    monkeypatch.setattr(shutil, "rmtree", boom)
    res = mgr.cleanup()
    assert res.removed_confirmed is False
    assert res.remaining_paths == (str(mgr.run_dir),)
    assert res.operator_instructions is not None


def test_fixture_cleanup_succeeds_when_file_chmod_raises_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Container subuid files inside a host-owned workspace cannot be chmodded by host user."""
    mgr = SyntheticFixtureManager(run_id="run-subuid-rm", lab_root=tmp_path / "lab")
    ws = mgr.create_writable_workspace()
    target = ws / "allowed_output.txt"
    target.write_text("subuid-owned\n", encoding="utf-8")

    real_chmod = os.chmod

    def fake_chmod(path: str | bytes | os.PathLike[str] | os.PathLike[bytes], mode: int) -> None:
        if os.fspath(path) == os.fspath(target):
            raise PermissionError("Operation not permitted")
        real_chmod(path, mode)

    monkeypatch.setattr(os, "chmod", fake_chmod)
    res = mgr.cleanup()
    assert res.removed_confirmed is True
    assert not mgr.run_dir.exists()
