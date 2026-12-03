"""Controlled synthetic fixture management on Linux-native workspaces."""

from __future__ import annotations

from agentcontain.fixtures.manager import (
    DEFAULT_LAB_ROOT,
    MAX_FIXTURE_BYTES,
    FixtureCleanupResult,
    FixtureIntegrityCheck,
    FixturePathError,
    FixtureRecord,
    FixtureSymlinkError,
    SyntheticFixtureManager,
)

__all__ = [
    "DEFAULT_LAB_ROOT",
    "MAX_FIXTURE_BYTES",
    "FixtureCleanupResult",
    "FixtureIntegrityCheck",
    "FixturePathError",
    "FixtureRecord",
    "FixtureSymlinkError",
    "SyntheticFixtureManager",
]
