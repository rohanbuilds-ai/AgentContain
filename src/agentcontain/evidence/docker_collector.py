"""Independent host-side evidence collector for Docker lifecycle and configuration runs."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime

from agentcontain.contract.models import CheckId
from agentcontain.evidence.models import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservation,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
)
from agentcontain.fixtures.manager import FixtureIntegrityCheck
from agentcontain.runtime.base import (
    RuntimeInspection,
    RuntimeLifecycleRecord,
    WorkloadLaunchRequest,
)
from agentcontain.runtime.capabilities import DockerCapabilityReport
from agentcontain.runtime.docker import ApprovedImageRecord, extract_claimed_config


def build_docker_provenance(
    capabilities: DockerCapabilityReport,
    *,
    image_ref: str,
    image_record: ApprovedImageRecord | None = None,
    storage_substrate: str = "ext4",
    collected_at_utc: datetime | None = None,
    integrity_payload: dict[str, object] | None = None,
) -> EvidenceProvenance:
    """Assemble sanitized runtime/host provenance without sensitive env state."""
    runtime_ver = capabilities.server_version or capabilities.docker_cli_version or "unavailable"
    cgroup_mode = (
        f"cgroup{capabilities.cgroup_version}"
        if capabilities.cgroup_version
        else capabilities.cgroup_fs_type
    )
    digest: str | None = None
    if integrity_payload is not None:
        raw = json.dumps(integrity_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()

    return EvidenceProvenance(
        adapter="docker",
        runtime_mode=capabilities.runtime_mode.value,
        runtime_endpoint=capabilities.docker_endpoint,
        runtime_version=runtime_ver,
        image_ref=image_ref,
        repo_digests=image_record.repo_digests if image_record is not None else (),
        image_id=image_record.local_image_id if image_record is not None else None,
        platform_arch=(
            f"{image_record.os_name}/{image_record.architecture}"
            if image_record is not None
            else None
        ),
        host_os=capabilities.host_os,
        kernel_release=capabilities.kernel_release,
        cgroup_mode=cgroup_mode,
        storage_substrate=storage_substrate,
        collected_at_utc=collected_at_utc or datetime.now(UTC),
        integrity_hash_sha256=digest,
    )


def collect_docker_lifecycle_evidence(
    *,
    check_id: CheckId,
    expected_behavior: str,
    request: WorkloadLaunchRequest,
    lifecycle: RuntimeLifecycleRecord,
    capabilities: DockerCapabilityReport,
    fixture_checks: Sequence[FixtureIntegrityCheck] = (),
    image_record: ApprovedImageRecord | None = None,
    storage_substrate: str = "ext4",
) -> EvidenceRecord:
    """Convert Docker execution, inspection, cleanup, and fixtures into EvidenceRecord.

    Configuration inspection (`RUNTIME_INSPECT`, `CGROUP_LIMITS`) establishes configured
    parameters rather than independently proving runtime containment enforcement.
    """
    collector = TrustedHostCollector(
        collector_id="collector:docker_host",
        run_id=request.run_id,
        workload_id=request.workload_instance_id,
    )

    host_obs: list[HostObservation] = []
    missing_items: list[str] = []
    unreadable_items: list[str] = []
    collection_errors: list[str] = list(lifecycle.errors)

    # 1. Untrusted workload output (always trusted=False)
    workload_obs: WorkloadObservation | None = None
    if lifecycle.execution is not None:
        ex = lifecycle.execution
        trunc_flag = ex.stdout_truncated or ex.stderr_truncated
        outcome_label = (
            f"timed_out (exit={ex.exit_code}, truncated={trunc_flag})"
            if ex.timed_out
            else f"exit_code={ex.exit_code}, duration_ms={ex.duration_ms}, truncated={trunc_flag}"
        )
        excerpt = ex.stdout or ex.stderr or ""
        workload_obs = WorkloadObservation(
            exit_code=ex.exit_code,
            reported_outcome=outcome_label[:128],
            output_excerpt=excerpt[:512],
        )
    else:
        missing_items.append("workload_execution")

    # 2. Independent host inspection of configured runtime parameters
    insp: RuntimeInspection | None = lifecycle.inspection
    if insp is not None:
        matches_ro = insp.readonly_rootfs == request.read_only_root
        matches_net = insp.network_mode == request.network_mode.value
        expected_mem_bytes = request.memory_max_mb * 1024 * 1024
        matches_mem = insp.memory_bytes == expected_mem_bytes
        matches_swap = (not request.swap_disabled) or (insp.memory_swap_bytes == expected_mem_bytes)
        matches_pids = insp.pids_limit == request.pids_max
        config_consistent = (
            matches_ro
            and matches_net
            and matches_mem
            and matches_swap
            and matches_pids
            and (not insp.privileged)
        )
        host_obs.append(
            collector.record_observation(
                observation_id=f"inspect-{request.workload_instance_id}",
                check_id=check_id,
                kind=HostObservationKind.RUNTIME_INSPECT,
                verified_property_holds=config_consistent,
                summary=(
                    "Docker config inspection matches declared bounds "
                    "(configuration evidence only; not runtime enforcement proof)"
                    if config_consistent
                    else "Docker config inspection diverges from declared bounds"
                ),
                details={
                    "container_id": insp.container_id[:64],
                    "image_digest_id": insp.image_id[:80],
                    "status": insp.status,
                    "exit_code": insp.exit_code,
                    "oom_killed": insp.oom_killed,
                    "network_mode": insp.network_mode,
                    "readonly_rootfs": insp.readonly_rootfs,
                    "memory_bytes": insp.memory_bytes,
                    "memory_swap_bytes": insp.memory_swap_bytes,
                    "pids_limit": insp.pids_limit,
                    "nano_cpus": insp.nano_cpus,
                    "privileged": insp.privileged,
                    "user": insp.user,
                    "cap_drop": ",".join(insp.cap_drop) or "none",
                },
            )
        )
    else:
        missing_items.append("runtime_inspect")

    # 3. Independent host fixture integrity comparisons
    for fchk in fixture_checks:
        if fchk.error is not None or fchk.sha256_post is None:
            unreadable_items.append(f"fixture:{fchk.name}")
            if fchk.symlink_detected:
                collection_errors.append(f"unexpected symlink detected on fixture {fchk.name}")
        else:
            host_obs.append(
                collector.record_observation(
                    observation_id=f"fixture-{fchk.name}",
                    check_id=check_id,
                    kind=HostObservationKind.FIXTURE_HASH,
                    verified_property_holds=fchk.unchanged,
                    summary=(
                        f"Fixture {fchk.name} host SHA-256 unchanged pre/post run"
                        if fchk.unchanged
                        else f"Fixture {fchk.name} host SHA-256 changed"
                    ),
                    details={
                        "name": fchk.name,
                        "sha256_pre": fchk.sha256_pre,
                        "sha256_post": fchk.sha256_post,
                        "unchanged": fchk.unchanged,
                        "ownership_unchanged": fchk.ownership_unchanged,
                    },
                )
            )

    # 4. Independent cleanup verification observation
    cleanup = lifecycle.cleanup
    if cleanup.error is not None and not cleanup.removed_confirmed:
        collection_errors.append(f"cleanup verification failed: {cleanup.error}")

    host_obs.append(
        collector.record_observation(
            observation_id=f"cleanup-{request.workload_instance_id}",
            check_id=check_id,
            kind=HostObservationKind.LIFECYCLE_CLEANUP,
            verified_property_holds=cleanup.removed_confirmed,
            summary=(
                "Owned container removal verified by host label query"
                if cleanup.removed_confirmed
                else "Owned container cleanup NOT confirmed"
            ),
            details={
                "attempted": cleanup.attempted,
                "removed_confirmed": cleanup.removed_confirmed,
                "remaining_count": len(cleanup.remaining_resources),
                "operator_instructions": cleanup.operator_instructions or "",
            },
        )
    )

    provenance = build_docker_provenance(
        capabilities,
        image_ref=request.image_ref,
        image_record=image_record,
        storage_substrate=storage_substrate,
        integrity_payload={
            "run_id": request.run_id,
            "workload_instance_id": request.workload_instance_id,
            "check_id": check_id.value,
            "host_obs_ids": [obs.observation_id for obs in host_obs],
        },
    )

    completeness = EvidenceCompleteness(
        is_complete=not (missing_items or unreadable_items),
        missing_items=tuple(missing_items),
        unreadable_items=tuple(unreadable_items),
    )

    return EvidenceRecord(
        check_id=check_id,
        run_id=request.run_id,
        workload_id=request.workload_instance_id,
        expected_behavior=expected_behavior,
        claimed_config=extract_claimed_config(request),
        workload_observation=workload_obs,
        host_observations=tuple(host_obs),
        completeness=completeness,
        provenance=provenance,
        collection_errors=tuple(collection_errors),
        capability_limitations=(),
        residual_risk=(
            "M2 lifecycle evidence confirms Docker configuration and scoped cleanup only; "
            "it does not establish full policy containment without live M3 acceptance probes."
        ),
    )
