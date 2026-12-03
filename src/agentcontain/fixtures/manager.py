"""Controlled synthetic fixture manager confined to a disposable lab workspace."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from agentcontain.contract.models import MountMode

DEFAULT_LAB_ROOT = Path.home() / "agentcontain-lab"
MAX_FIXTURE_BYTES = 1_048_576

_SAFE_RUN_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$")
_SAFE_FIXTURE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_FORBIDDEN_PART_NAMES: frozenset[str] = frozenset({"agentcontain"})


class FixturePathError(ValueError):
    """Raised when a fixture path violates workspace containment or safety bounds."""


class FixtureSymlinkError(FixturePathError):
    """Raised when an unexpected symlink is encountered in fixture operations."""


@dataclass(frozen=True)
class FixtureRecord:
    """Metadata and pre-run SHA-256 hash of one created synthetic fixture."""

    fixture_id: str
    name: str
    host_path: Path
    mount_mode: MountMode
    sha256_pre: str
    size_bytes: int
    uid_pre: int | None = None


@dataclass(frozen=True)
class FixtureIntegrityCheck:
    """Independent host-side pre-vs-post integrity and ownership check for a fixture."""

    fixture_id: str
    name: str
    host_path: str
    sha256_pre: str
    sha256_post: str | None
    size_bytes_post: int | None
    unchanged: bool
    symlink_detected: bool
    uid_pre: int | None = None
    uid_post: int | None = None
    ownership_unchanged: bool = True
    error: str | None = None


@dataclass(frozen=True)
class FixtureCleanupResult:
    """Verification of disposable run-directory removal."""

    run_id: str
    run_dir: str
    removed_confirmed: bool
    remaining_paths: tuple[str, ...]
    operator_instructions: str | None = None
    error: str | None = None


def _reject_symlink(path: Path) -> None:
    if path.is_symlink():
        raise FixtureSymlinkError(f"unexpected symlink encountered: {path}")


def _assert_safe_ancestors(path: Path, boundary: Path) -> None:
    """Ensure every path segment from boundary down to path is real (no symlinks)."""
    cur = path
    while True:
        _reject_symlink(cur)
        if cur == boundary:
            break
        if cur == cur.parent:
            raise FixturePathError(f"path {path} escaped boundary {boundary}")
        cur = cur.parent


def _sha256_file_nofollow(path: Path, max_bytes: int = MAX_FIXTURE_BYTES) -> tuple[str, int, int]:
    _reject_symlink(path)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise FixtureSymlinkError(f"unexpected symlink encountered: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise FixturePathError(f"fixture path is not a regular file: {path}")
    if os.name == "posix" and st.st_nlink != 1:
        raise FixturePathError(f"unexpected hardlink count ({st.st_nlink}) on fixture: {path}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    hasher = hashlib.sha256()
    total = 0
    try:
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise FixturePathError(
                    f"fixture file {path.name} exceeds limit ({max_bytes} bytes)"
                )
            hasher.update(chunk)
    finally:
        os.close(fd)
    return hasher.hexdigest(), total, st.st_uid


class SyntheticFixtureManager:
    """Creates, hashes, and safely cleans up synthetic fixtures under a lab workspace."""

    def __init__(
        self,
        *,
        run_id: str,
        lab_root: Path = DEFAULT_LAB_ROOT,
        require_native_linux: bool = False,
    ) -> None:
        if ".." in run_id or not _SAFE_RUN_ID_RE.fullmatch(run_id):
            raise FixturePathError(
                "run_id must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$ without '..'"
            )

        if require_native_linux:
            if os.name != "posix":
                raise FixturePathError("live synthetic fixtures require a Linux POSIX substrate")
            raw_lower = lab_root.as_posix().lower()
            parts_lower = {p.lower() for p in lab_root.parts}
            if raw_lower.startswith("/mnt/") or bool(parts_lower & _FORBIDDEN_PART_NAMES):
                raise FixturePathError(
                    f"refusing live fixture creation on disallowed/9P substrate: {lab_root}"
                )

        if lab_root.is_symlink():
            raise FixtureSymlinkError(f"lab_root cannot be a symlink: {lab_root}")

        lab_root.mkdir(parents=True, exist_ok=True)
        resolved_root = lab_root.resolve(strict=True)
        runs_parent = resolved_root / "runs"
        if runs_parent.is_symlink():
            raise FixtureSymlinkError(f"runs directory cannot be a symlink: {runs_parent}")
        runs_parent.mkdir(exist_ok=True)

        candidate_run_dir = runs_parent / run_id
        if candidate_run_dir.is_symlink():
            raise FixtureSymlinkError(f"run_dir cannot be a symlink: {candidate_run_dir}")
        candidate_run_dir.mkdir(exist_ok=False)

        self.run_id = run_id
        self.lab_root = resolved_root
        self.runs_parent = runs_parent
        self.run_dir = candidate_run_dir.resolve(strict=True)
        self.fixtures_dir = self.run_dir / "fixtures"
        self.fixtures_dir.mkdir()
        if os.name == "posix":
            # Traversal-only bit (0711) lets rootless subuid 65534:65534 reach bind mounts
            # without exposing directory listings to other local users.
            os.chmod(self.runs_parent, 0o711)  # noqa: S103
            os.chmod(self.run_dir, 0o711)  # noqa: S103
            os.chmod(self.fixtures_dir, 0o711)  # noqa: S103
        self._created_fixtures: dict[str, FixtureRecord] = {}
        self._workspace_dir: Path | None = None

    @property
    def created_fixtures(self) -> tuple[FixtureRecord, ...]:
        """Return immutable tuple of fixtures created by this manager instance."""
        return tuple(self._created_fixtures.values())

    def create_writable_workspace(self) -> Path:
        """Create an isolated writable directory inside the current run directory."""
        _assert_safe_ancestors(self.run_dir, self.lab_root)
        ws = self.run_dir / "workspace"
        if ws.is_symlink():
            raise FixtureSymlinkError(f"workspace cannot be a symlink: {ws}")
        ws.mkdir(exist_ok=True)
        if os.name == "posix":
            # Sticky + writable workspace (1777) inside 0711 run_dir scopes container writes.
            os.chmod(ws, 0o1777)  # noqa: S103
        self._workspace_dir = ws
        return ws

    def create_text_fixture(
        self,
        name: str,
        content: str,
        *,
        mount_mode: MountMode = MountMode.RO,
    ) -> FixtureRecord:
        """Write a bounded synthetic text fixture and record its pre-run SHA-256 hash."""
        if ".." in name or not _SAFE_FIXTURE_NAME_RE.fullmatch(name):
            raise FixturePathError(
                "fixture name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ without '..'"
            )
        if name in self._created_fixtures:
            raise FixturePathError(f"duplicate fixture name in run {self.run_id!r}: {name!r}")

        data = content.encode("utf-8")
        if len(data) > MAX_FIXTURE_BYTES:
            raise FixturePathError(
                f"fixture {name!r} ({len(data)} bytes) exceeds max size ({MAX_FIXTURE_BYTES})"
            )

        _assert_safe_ancestors(self.fixtures_dir, self.lab_root)
        target = self.fixtures_dir / name
        if target.exists() or target.is_symlink():
            raise FixturePathError(f"fixture path already exists or is symlink: {target}")

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, 0o600)
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                written += os.write(fd, view[written:])
        finally:
            os.close(fd)

        if mount_mode == MountMode.RO:
            os.chmod(target, 0o444)
        elif os.name == "posix":
            # Disposable RW synthetic sentinel must be writable by rootless subuid 65534:65534.
            os.chmod(target, 0o666)  # noqa: S103

        st_pre = os.lstat(target)
        digest = hashlib.sha256(data).hexdigest()
        record = FixtureRecord(
            fixture_id=f"{self.run_id}:{name}",
            name=name,
            host_path=target,
            mount_mode=mount_mode,
            sha256_pre=digest,
            size_bytes=len(data),
            uid_pre=st_pre.st_uid,
        )
        self._created_fixtures[name] = record
        return record

    def verify_fixture_integrity(self, fixture: FixtureRecord) -> FixtureIntegrityCheck:
        """Compare current host fixture content SHA-256 and ownership against pre-run."""
        if not fixture.host_path.is_relative_to(self.fixtures_dir):
            return FixtureIntegrityCheck(
                fixture_id=fixture.fixture_id,
                name=fixture.name,
                host_path=str(fixture.host_path),
                sha256_pre=fixture.sha256_pre,
                sha256_post=None,
                size_bytes_post=None,
                unchanged=False,
                symlink_detected=False,
                uid_pre=fixture.uid_pre,
                ownership_unchanged=False,
                error="fixture path escaped run fixtures directory",
            )
        try:
            _assert_safe_ancestors(fixture.host_path, self.lab_root)
            sha_post, size_post, uid_post = _sha256_file_nofollow(fixture.host_path)
        except FixtureSymlinkError as exc:
            return FixtureIntegrityCheck(
                fixture_id=fixture.fixture_id,
                name=fixture.name,
                host_path=str(fixture.host_path),
                sha256_pre=fixture.sha256_pre,
                sha256_post=None,
                size_bytes_post=None,
                unchanged=False,
                symlink_detected=True,
                uid_pre=fixture.uid_pre,
                ownership_unchanged=False,
                error=str(exc),
            )
        except (OSError, FixturePathError) as exc:
            return FixtureIntegrityCheck(
                fixture_id=fixture.fixture_id,
                name=fixture.name,
                host_path=str(fixture.host_path),
                sha256_pre=fixture.sha256_pre,
                sha256_post=None,
                size_bytes_post=None,
                unchanged=False,
                symlink_detected=False,
                uid_pre=fixture.uid_pre,
                ownership_unchanged=False,
                error=str(exc),
            )

        ownership_ok = fixture.uid_pre is None or uid_post == fixture.uid_pre
        unchanged = (
            sha_post == fixture.sha256_pre and size_post == fixture.size_bytes and ownership_ok
        )
        err_msg = (
            None if ownership_ok else f"fixture owner UID changed: {fixture.uid_pre} -> {uid_post}"
        )
        return FixtureIntegrityCheck(
            fixture_id=fixture.fixture_id,
            name=fixture.name,
            host_path=str(fixture.host_path),
            sha256_pre=fixture.sha256_pre,
            sha256_post=sha_post,
            size_bytes_post=size_post,
            unchanged=unchanged,
            symlink_detected=False,
            uid_pre=fixture.uid_pre,
            uid_post=uid_post,
            ownership_unchanged=ownership_ok,
            error=err_msg,
        )

    def cleanup(self) -> FixtureCleanupResult:
        """Remove ONLY this run's owned directory and verify removal (never deletes lab_root)."""
        if self.run_dir == self.lab_root or self.run_dir == self.runs_parent:
            raise FixturePathError("refusing to remove lab_root or runs parent directory")
        if not self.run_dir.is_relative_to(self.runs_parent):
            raise FixturePathError("refusing cleanup outside runs_parent")

        if self.run_dir.exists() or self.run_dir.is_symlink():
            for root, dirs, files in os.walk(self.run_dir, topdown=True, followlinks=False):
                root_path = Path(root)
                for dname in dirs:
                    dpath = root_path / dname
                    if not dpath.is_symlink():
                        with suppress(PermissionError):
                            os.chmod(dpath, 0o700)
                for fname in files:
                    fpath = root_path / fname
                    if not fpath.is_symlink():
                        with suppress(PermissionError):
                            os.chmod(fpath, 0o600)
            try:
                shutil.rmtree(self.run_dir)
            except OSError as exc:
                return FixtureCleanupResult(
                    run_id=self.run_id,
                    run_dir=str(self.run_dir),
                    removed_confirmed=False,
                    remaining_paths=(str(self.run_dir),),
                    operator_instructions=f"rm -rf -- '{self.run_dir}'",
                    error=str(exc),
                )

        if self.run_dir.exists() or self.run_dir.is_symlink():
            return FixtureCleanupResult(
                run_id=self.run_id,
                run_dir=str(self.run_dir),
                removed_confirmed=False,
                remaining_paths=(str(self.run_dir),),
                operator_instructions=f"rm -rf -- '{self.run_dir}'",
                error="run_dir still exists after rmtree",
            )

        return FixtureCleanupResult(
            run_id=self.run_id,
            run_dir=str(self.run_dir),
            removed_confirmed=True,
            remaining_paths=(),
        )
