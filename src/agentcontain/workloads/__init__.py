"""Trusted synthetic workload registry."""

from __future__ import annotations

from agentcontain.workloads.registry import (
    TrustedWorkloadSpec,
    WorkloadId,
    build_trusted_workload,
)

__all__ = [
    "TrustedWorkloadSpec",
    "WorkloadId",
    "build_trusted_workload",
]
