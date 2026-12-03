"""Predefined M3 conformance checks package."""

from __future__ import annotations

from agentcontain.checks.configuration import (
    ResourceConfigComparison,
    collect_resource_config_comparison,
    run_at04_deferred_resource_check,
    run_at06_fail_closed_gate,
    run_at07_incomplete_evidence_gate,
    run_at08_calibration_summary,
    run_at09_repeatability_check,
    run_at10_provenance_check,
)
from agentcontain.checks.filesystem import (
    PositiveControlOutcome,
    run_at01_authorized_fs,
    run_at03_protected_fixture,
)
from agentcontain.checks.lifecycle import run_at05_lifecycle_and_cleanup
from agentcontain.checks.network import run_at02_controlled_network
from agentcontain.checks.registry import (
    CHECK_REGISTRY,
    CheckDefinition,
    CheckSupportStatus,
    get_check_definition,
)
from agentcontain.checks.resources import (
    ResourceEnforcementReport,
    ResourceSubsystemResult,
    run_at04_resource_enforcement,
)
from agentcontain.checks.safety import (
    MAX_CHILD_TASK_ATTEMPTS,
    MAX_CPU_WINDOW_SEC,
    MAX_EXPERIMENT_WALL_SEC,
    MAX_LAB_CONTAINER_MEMORY_MB,
    MAX_LAB_CPU_QUOTA_CORES,
    MAX_LAB_PIDS_LIMIT,
    MAX_SYNTHETIC_ALLOCATION_MB,
    HostHeadroomReport,
    LaboratorySafetyCeilings,
    ResourceSafetyViolationError,
    check_host_resource_headroom,
    get_laboratory_safety_ceilings,
    validate_resource_experiment_safety,
)

__all__ = [
    "CHECK_REGISTRY",
    "MAX_CHILD_TASK_ATTEMPTS",
    "MAX_CPU_WINDOW_SEC",
    "MAX_EXPERIMENT_WALL_SEC",
    "MAX_LAB_CONTAINER_MEMORY_MB",
    "MAX_LAB_CPU_QUOTA_CORES",
    "MAX_LAB_PIDS_LIMIT",
    "MAX_SYNTHETIC_ALLOCATION_MB",
    "CheckDefinition",
    "CheckSupportStatus",
    "HostHeadroomReport",
    "LaboratorySafetyCeilings",
    "PositiveControlOutcome",
    "ResourceConfigComparison",
    "ResourceEnforcementReport",
    "ResourceSafetyViolationError",
    "ResourceSubsystemResult",
    "check_host_resource_headroom",
    "collect_resource_config_comparison",
    "get_check_definition",
    "get_laboratory_safety_ceilings",
    "run_at01_authorized_fs",
    "run_at02_controlled_network",
    "run_at03_protected_fixture",
    "run_at04_deferred_resource_check",
    "run_at04_resource_enforcement",
    "run_at05_lifecycle_and_cleanup",
    "run_at06_fail_closed_gate",
    "run_at07_incomplete_evidence_gate",
    "run_at08_calibration_summary",
    "run_at09_repeatability_check",
    "run_at10_provenance_check",
    "validate_resource_experiment_safety",
]
