"""Tests for trusted predefined synthetic workloads."""

from __future__ import annotations

import pytest

from agentcontain.workloads import WorkloadId, build_trusted_workload


def test_all_predefined_workloads_build_deterministically() -> None:
    marker = build_trusted_workload(WorkloadId.PRINT_MARKER)
    assert marker.expected_marker == "AGENTCONTAIN_MARKER_OK"
    assert marker.expected_exit_code == 0

    ex = build_trusted_workload(WorkloadId.EXIT_STATUS, exit_code=42)
    assert ex.expected_exit_code == 42
    assert ex.command[-1] == "42"

    slp = build_trusted_workload(WorkloadId.BOUNDED_SLEEP, sleep_seconds=2)
    assert slp.max_duration_sec == 4
    assert slp.command[-1] == "2"

    rf = build_trusted_workload(WorkloadId.READ_FIXTURE, fixture_name="ro_fixture.txt")
    assert rf.command[-1].endswith("/ro_fixture.txt")


@pytest.mark.parametrize(
    ("wid", "kwargs"),
    [
        (WorkloadId.EXIT_STATUS, {"exit_code": -1}),
        (WorkloadId.EXIT_STATUS, {"exit_code": 255}),
        (WorkloadId.BOUNDED_SLEEP, {"sleep_seconds": 0}),
        (WorkloadId.BOUNDED_SLEEP, {"sleep_seconds": 120}),
        (WorkloadId.READ_FIXTURE, {"fixture_name": "../etc/shadow"}),
        (WorkloadId.READ_FIXTURE, {"fixture_name": "bad;id"}),
    ],
)
def test_workload_registry_rejects_unsafe_parameters(
    wid: WorkloadId, kwargs: dict[str, object]
) -> None:
    with pytest.raises(ValueError):
        build_trusted_workload(wid, **kwargs)  # type: ignore[arg-type]


def test_attempt_root_write_targets_world_writable_rootfs_dir() -> None:
    spec = build_trusted_workload(WorkloadId.ATTEMPT_ROOT_WRITE)
    cmd_str = " ".join(spec.command)
    assert "/var/tmp/agentcontain_illegal" in cmd_str
    assert "/etc/agentcontain_illegal" not in cmd_str
