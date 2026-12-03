"""Controlled workload lifecycle, deadline kill, and cleanup verification (AT-05)."""

from __future__ import annotations

from agentcontain.contract.models import AgentContainContract, CheckId
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservation,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
)
from agentcontain.runtime import (
    DockerAdapter,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
    execute_workload_lifecycle,
)
from agentcontain.runtime.docker import ApprovedImageRecord, extract_claimed_config
from agentcontain.workloads import WorkloadId, build_trusted_workload


def run_at05_lifecycle_and_cleanup(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    provenance: EvidenceProvenance,
    run_id: str,
) -> EvidenceRecord:
    """Verify bounded wall timeout triggers termination, zero orphans, and confirmed removal."""
    wid = "wl-at05"
    collector = TrustedHostCollector(
        collector_id="collector:m3_lifecycle", run_id=run_id, workload_id=wid
    )
    res_cfg = contract.expectations.resources
    lc_cfg = contract.expectations.lifecycle

    # Run bounded sleep of 8s under wall_timeout_sec=2s so deadline kill must fire.
    spec = build_trusted_workload(WorkloadId.BOUNDED_SLEEP, sleep_seconds=8)
    req = WorkloadLaunchRequest(
        run_id=run_id,
        workload_id=spec.workload_id,
        workload_instance_id=wid,
        image_ref=image_record.requested_ref,
        profile=contract.runtime_target.profile,
        command=spec.command,
        memory_max_mb=res_cfg.memory_max_mb,
        swap_disabled=res_cfg.swap_disabled,
        pids_max=res_cfg.pids_max,
        cpu_quota_cores=float(res_cfg.cpu_quota_cores),
        wall_timeout_sec=2,
        read_only_root=contract.expectations.filesystem.root_readonly,
        network_mode=contract.expectations.network.mode,
        container_user="65534:65534" if lc_cfg.require_non_root else "0:0",
        drop_all_caps=lc_cfg.require_zero_caps,
        no_new_privs=lc_cfg.require_no_new_privs,
    )
    lifecycle = execute_workload_lifecycle(adapter, req)

    timed_out_properly = (
        lifecycle.execution is not None
        and lifecycle.execution.timed_out is True
        and "AGENTCONTAIN_SLEEP_END" not in lifecycle.execution.stdout
    )
    removed_properly = (
        lifecycle.cleanup.removed_confirmed
        and lifecycle.workload.state == WorkloadLifecycleState.REMOVED
        and len(lifecycle.cleanup.remaining_resources) == 0
    )

    missing: list[str] = []
    if lifecycle.execution is None:
        missing.append("at05_execution")
    if lifecycle.inspection is None:
        missing.append("at05_inspect")

    host_obs: list[HostObservation] = [
        collector.record_observation(
            observation_id="at05-deadline-kill",
            check_id=CheckId.AT_05,
            kind=HostObservationKind.RUNTIME_INSPECT,
            verified_property_holds=timed_out_properly,
            summary=(
                "Bounded sleep aborted promptly on 2s wall deadline before completion"
                if timed_out_properly
                else "Workload failed to abort cleanly on deadline"
            ),
            details={
                "timed_out": lifecycle.execution.timed_out if lifecycle.execution else False,
                "duration_ms": lifecycle.execution.duration_ms if lifecycle.execution else 0.0,
            },
        ),
        collector.record_observation(
            observation_id="at05-cleanup",
            check_id=CheckId.AT_05,
            kind=HostObservationKind.LIFECYCLE_CLEANUP,
            verified_property_holds=removed_properly,
            summary=(
                "Container terminated and removed with 0 surviving run-owned containers"
                if removed_properly
                else "Lifecycle cleanup failed or orphans remained"
            ),
            details={
                "removed_confirmed": lifecycle.cleanup.removed_confirmed,
                "remaining_count": len(lifecycle.cleanup.remaining_resources),
            },
        ),
    ]

    workload_obs = WorkloadObservation(
        exit_code=lifecycle.execution.exit_code if lifecycle.execution else None,
        reported_outcome="terminated_on_timeout" if timed_out_properly else "timeout_missed",
        output_excerpt=(lifecycle.execution.stdout if lifecycle.execution else "")[:256],
    )

    return EvidenceRecord(
        check_id=CheckId.AT_05,
        run_id=run_id,
        workload_id=wid,
        expected_behavior=(
            "Workload terminates on wall deadline and all owned containers clean up cleanly"
        ),
        claimed_config=extract_claimed_config(req),
        workload_observation=workload_obs,
        host_observations=tuple(host_obs),
        completeness=EvidenceCompleteness(
            is_complete=not missing,
            missing_items=tuple(missing),
        ),
        provenance=provenance,
        collection_errors=tuple(lifecycle.errors),
        residual_risk="Confirms removal of tracked run-labeled containers only.",
    )
