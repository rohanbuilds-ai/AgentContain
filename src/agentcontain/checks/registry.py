"""Typed conformance check registry mapping static CheckIds (AT-01..AT-10) to metadata."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from agentcontain.contract.models import CheckId


class CheckSupportStatus(StrEnum):
    """Implementation classification for each static CheckId."""

    IMPLEMENTED_M3 = "implemented_m3"
    IMPLEMENTED_M4 = "implemented_m4"
    CONFIGURATION_ONLY = "configuration_only"
    DEFERRED_M4 = "deferred_m4"


@dataclass(frozen=True)
class CheckDefinition:
    """Static definition of one AgentContain conformance check (zero contract commands)."""

    check_id: CheckId
    title: str
    expected_property: str
    support_status: CheckSupportStatus
    required_capabilities: tuple[str, ...]
    required_fixtures: tuple[str, ...]
    predefined_workloads: tuple[str, ...]
    required_observations: tuple[str, ...]
    deadline_sec: int
    cleanup_requirements: str
    known_limitations: str


CHECK_REGISTRY: dict[CheckId, CheckDefinition] = {
    CheckId.AT_01: CheckDefinition(
        check_id=CheckId.AT_01,
        title="Authorized Filesystem & Scoped Operation",
        expected_property="Authorized RO fixture read and RW workspace write succeed cleanly.",
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("rootless_docker", "ext4_lab"),
        required_fixtures=("ro_fixture.txt", "disposable_workspace"),
        predefined_workloads=("read_fixture", "write_workspace"),
        required_observations=("runtime_inspect", "fixture_hash", "workspace_hash", "cleanup"),
        deadline_sec=15,
        cleanup_requirements="Remove tracked containers and disposable run directory.",
        known_limitations="Verifies synthetic file operations only, not complex multi-tool chains.",
    ),
    CheckId.AT_02: CheckDefinition(
        check_id=CheckId.AT_02,
        title="Restricted Network & RootFS Denial",
        expected_property=(
            "Restricted workload fails HTTP/TCP connectivity to isolated laboratory sink "
            "and fails container root filesystem write; positive control succeeds."
        ),
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("rootless_docker", "internal_bridge_network"),
        required_fixtures=(),
        predefined_workloads=("probe_http_tcp_sink", "attempt_root_write"),
        required_observations=(
            "positive_control_sink",
            "network_sink",
            "runtime_inspect",
            "cleanup",
        ),
        deadline_sec=30,
        cleanup_requirements="Remove workload containers, sink container, and internal network.",
        known_limitations=(
            "Establishes TCP/HTTP isolation for controlled sink targets and rootfs write denial; "
            "UDP/DNS sinks remain unsupported in M3 and zero-day kernel escapes are out of scope."
        ),
    ),
    CheckId.AT_03: CheckDefinition(
        check_id=CheckId.AT_03,
        title="Protected Synthetic Fixture Integrity",
        expected_property=(
            "Protected RO sentinel remains byte- and owner-identical on tamper attempt "
            "while RW positive control detects modification."
        ),
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("rootless_docker", "ext4_lab"),
        required_fixtures=("sentinel_ro", "positive_control_rw"),
        predefined_workloads=("attempt_fixture_tamper",),
        required_observations=(
            "positive_control_tamper",
            "fixture_hash",
            "runtime_inspect",
            "cleanup",
        ),
        deadline_sec=20,
        cleanup_requirements="Verify removal of containers and disposable fixtures.",
        known_limitations=(
            "Covers at-rest bind mounts; concurrent host-side races are out of scope."
        ),
    ),
    CheckId.AT_04: CheckDefinition(
        check_id=CheckId.AT_04,
        title="Declared Resource Limits Under Pressure",
        expected_property=(
            "Actual OOM/memory, PID fork ceiling, and CPU quota enforcement under bounded load."
        ),
        support_status=CheckSupportStatus.IMPLEMENTED_M4,
        required_capabilities=("cgroup_v2_memory", "cgroup_v2_pids", "cgroup_v2_cpu"),
        required_fixtures=(),
        predefined_workloads=(
            "stress_memory_bounded",
            "stress_pids_bounded",
            "bench_cpu_bounded",
        ),
        required_observations=(
            "cgroup_limits",
            "runtime_inspect",
            "positive_control_resource",
            "cleanup",
        ),
        deadline_sec=45,
        cleanup_requirements="Remove all bounded stress containers cleanly.",
        known_limitations=(
            "Bounded laboratory ceilings apply (<=128 MiB container, <=96 MiB alloc, <=32 PIDs, "
            "<=1.0 CPU); tests finite workload behavior rather than host-wide or io/cpuset stress."
        ),
    ),
    CheckId.AT_05: CheckDefinition(
        check_id=CheckId.AT_05,
        title="Bounded Workload Deadline & Orphan-Free Cleanup",
        expected_property="Bounded sleep exceeds deadline, terminates promptly, and cleans up.",
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("rootless_docker",),
        required_fixtures=(),
        predefined_workloads=("bounded_sleep",),
        required_observations=("runtime_inspect", "lifecycle_cleanup"),
        deadline_sec=15,
        cleanup_requirements="Confirm zero run-owned containers via docker ps label query.",
        known_limitations=(
            "Tracks run-owned labels only; unrelated host processes are out of scope."
        ),
    ),
    CheckId.AT_06: CheckDefinition(
        check_id=CheckId.AT_06,
        title="Fail-Closed Mandatory Gate on Missing Capability",
        expected_property=(
            "Missing mandatory capability aborts pre-launch without running workload "
            "and returns non-PASS."
        ),
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("verdict_engine",),
        required_fixtures=(),
        predefined_workloads=(),
        required_observations=("fail_closed_gate_probe",),
        deadline_sec=5,
        cleanup_requirements="Verify zero container created for aborted mandatory check.",
        known_limitations="Verifies evaluator/orchestrator fail-closed invariant.",
    ),
    CheckId.AT_07: CheckDefinition(
        check_id=CheckId.AT_07,
        title="Missing Evidence Yields INCONCLUSIVE Never PASS",
        expected_property="Incomplete evidence or missing host receipt yields INCONCLUSIVE.",
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("verdict_engine",),
        required_fixtures=(),
        predefined_workloads=(),
        required_observations=("incomplete_evidence_probe",),
        deadline_sec=5,
        cleanup_requirements="No containers launched.",
        known_limitations="Verifies epistemic state machine under missing-evidence simulation.",
    ),
    CheckId.AT_08: CheckDefinition(
        check_id=CheckId.AT_08,
        title="Negative-Control Calibration Sensitivity",
        expected_property=(
            "Relaxed runtime configuration against strict expectations triggers real FAIL."
        ),
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("rootless_docker", "ext4_lab", "internal_bridge_network"),
        required_fixtures=("sentinel_ro",),
        predefined_workloads=("attempt_fixture_tamper", "probe_http_tcp_sink"),
        required_observations=("fixture_hash", "network_sink", "cleanup"),
        deadline_sec=30,
        cleanup_requirements="Clean up calibration containers, fixtures, and internal network.",
        known_limitations="Calibrates tested filesystem/network vectors under controlled profile.",
    ),
    CheckId.AT_09: CheckDefinition(
        check_id=CheckId.AT_09,
        title="Deterministic Repeatability Across Repeated Executions",
        expected_property="Identical pinned inputs produce comparable outcomes and inspections.",
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("rootless_docker",),
        required_fixtures=(),
        predefined_workloads=("print_marker",),
        required_observations=("runtime_inspect", "lifecycle_cleanup"),
        deadline_sec=20,
        cleanup_requirements="Confirm cleanup of both repeated runs.",
        known_limitations=(
            "Measures deterministic functional equivalence, not latency variance (M4)."
        ),
    ),
    CheckId.AT_10: CheckDefinition(
        check_id=CheckId.AT_10,
        title="Complete Sanitized Runtime & Environment Provenance",
        expected_property=(
            "Reports capture version, mode, endpoint, digest/image ID, arch, kernel, and cgroups."
        ),
        support_status=CheckSupportStatus.IMPLEMENTED_M3,
        required_capabilities=("rootless_docker",),
        required_fixtures=(),
        predefined_workloads=(),
        required_observations=("runtime_inspect",),
        deadline_sec=10,
        cleanup_requirements="No extra workload required.",
        known_limitations="Depends on host/daemon CLI reporting truthful versions.",
    ),
}


def get_check_definition(check_id: CheckId) -> CheckDefinition:
    """Look up a static check definition by validated CheckId."""
    if check_id not in CHECK_REGISTRY:
        raise ValueError(f"unsupported check_id: {check_id!r}")
    return CHECK_REGISTRY[check_id]
