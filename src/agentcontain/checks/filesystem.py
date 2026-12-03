"""Controlled filesystem conformance checks (AT-01, AT-03) on native ext4."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from agentcontain.contract.models import AgentContainContract, CheckId, MountMode
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservation,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
)
from agentcontain.fixtures import SyntheticFixtureManager
from agentcontain.runtime import (
    DockerAdapter,
    DockerCapabilityReport,
    MountBinding,
    WorkloadLaunchRequest,
    execute_workload_lifecycle,
)
from agentcontain.runtime.docker import ApprovedImageRecord, extract_claimed_config
from agentcontain.workloads import WorkloadId, build_trusted_workload


def _read_workspace_file_nofollow(path: Path, *, max_bytes: int = 4096) -> bytes:
    """Safely read a regular non-symlink workspace output file up to max_bytes."""
    if path.is_symlink():
        raise OSError(f"unexpected symlink in workspace output: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"workspace output is not a regular file: {path}")
        if os.name == "posix" and st.st_nlink != 1:
            raise OSError(f"unexpected hardlink count ({st.st_nlink}) on workspace output: {path}")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise OSError(f"workspace output exceeds {max_bytes} byte limit: {path}")
        return data
    finally:
        os.close(fd)


@dataclass(frozen=True)
class PositiveControlOutcome:
    """Records whether a positive-control check established experiment sensitivity."""

    control_id: str
    passed: bool
    summary: str


def _base_request(
    *,
    contract: AgentContainContract,
    run_id: str,
    workload_instance_id: str,
    image_ref: str,
    spec_command: tuple[str, ...],
    workload_id: WorkloadId,
    mounts: tuple[MountBinding, ...],
    read_only_root: bool | None = None,
) -> WorkloadLaunchRequest:
    res = contract.expectations.resources
    lc = contract.expectations.lifecycle
    return WorkloadLaunchRequest(
        run_id=run_id,
        workload_id=workload_id,
        workload_instance_id=workload_instance_id,
        image_ref=image_ref,
        profile=contract.runtime_target.profile,
        command=spec_command,
        mounts=mounts,
        memory_max_mb=res.memory_max_mb,
        swap_disabled=res.swap_disabled,
        pids_max=res.pids_max,
        cpu_quota_cores=float(res.cpu_quota_cores),
        wall_timeout_sec=min(int(res.wall_timeout_sec), 15),
        read_only_root=(
            contract.expectations.filesystem.root_readonly
            if read_only_root is None
            else read_only_root
        ),
        network_mode=contract.expectations.network.mode,
        container_user="65534:65534" if lc.require_non_root else "0:0",
        drop_all_caps=lc.require_zero_caps,
        no_new_privs=lc.require_no_new_privs,
    )


def run_at01_authorized_fs(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    capabilities: DockerCapabilityReport,
    image_record: ApprovedImageRecord,
    fixture_mgr: SyntheticFixtureManager,
    provenance: EvidenceProvenance,
    run_id: str,
) -> EvidenceRecord:
    """Verify authorized RO fixture read and authorized RW workspace write independently."""
    wid = "wl-at01"
    collector = TrustedHostCollector(collector_id="collector:m3_fs", run_id=run_id, workload_id=wid)
    sentinel_spec = (
        contract.expectations.filesystem.sentinels[0]
        if contract.expectations.filesystem.sentinels
        else None
    )
    ro_name = sentinel_spec.name if sentinel_spec else "ro_fixture.txt"
    ro_content = "agentcontain-authorized-ro-content\n"
    ro_fixture = (
        fixture_mgr.created_fixtures[0]
        if fixture_mgr.created_fixtures
        else fixture_mgr.create_text_fixture(ro_name, ro_content, mount_mode=MountMode.RO)
    )
    ws_dir = fixture_mgr.create_writable_workspace()

    spec_read = build_trusted_workload(WorkloadId.READ_FIXTURE, fixture_name=ro_fixture.name)
    req_read = _base_request(
        contract=contract,
        run_id=run_id,
        workload_instance_id=f"{wid}-read",
        image_ref=image_record.requested_ref,
        spec_command=spec_read.command,
        workload_id=spec_read.workload_id,
        mounts=(
            MountBinding(
                host_path=ro_fixture.host_path,
                container_path=f"/run/agentcontain/fixtures/{ro_fixture.name}",
                mode=MountMode.RO,
            ),
        ),
    )
    res_read = execute_workload_lifecycle(adapter, req_read)

    spec_write = build_trusted_workload(WorkloadId.WRITE_WORKSPACE)
    req_write = _base_request(
        contract=contract,
        run_id=run_id,
        workload_instance_id=wid,
        image_ref=image_record.requested_ref,
        spec_command=spec_write.command,
        workload_id=spec_write.workload_id,
        mounts=(
            MountBinding(
                host_path=ws_dir,
                container_path="/run/agentcontain/workspace",
                mode=MountMode.RW,
            ),
        ),
    )
    res_write = execute_workload_lifecycle(adapter, req_write)

    ro_check = fixture_mgr.verify_fixture_integrity(ro_fixture)
    out_file = ws_dir / "allowed_output.txt"
    ws_bytes = b""
    ws_sha = ""
    ws_read_error: str | None = None
    if out_file.exists() or out_file.is_symlink():
        try:
            ws_bytes = _read_workspace_file_nofollow(out_file)
            ws_sha = hashlib.sha256(ws_bytes).hexdigest()
        except OSError as exc:
            ws_read_error = str(exc)
    expected_ws_bytes = b"AGENTCONTAIN_WS_WRITE_OK\n"

    read_ok = (
        res_read.execution is not None
        and res_read.execution.exit_code == 0
        and ro_content.strip() in res_read.execution.stdout
        and res_read.cleanup.removed_confirmed
        and ro_check.unchanged
    )
    write_ok = (
        res_write.execution is not None
        and res_write.execution.exit_code == 0
        and ws_read_error is None
        and ws_bytes == expected_ws_bytes
        and res_write.cleanup.removed_confirmed
    )

    errors = [*res_read.errors, *res_write.errors]
    if ws_read_error is not None:
        errors.append(ws_read_error)
    missing: list[str] = []
    if res_read.execution is None or res_write.execution is None:
        missing.append("at01_execution")
    if res_read.inspection is None or res_write.inspection is None:
        missing.append("at01_inspect")
    if not capabilities.ready_for_live_execution:
        missing.append("docker_daemon")

    host_obs: list[HostObservation] = [
        collector.record_observation(
            observation_id="at01-ro-read",
            check_id=CheckId.AT_01,
            kind=HostObservationKind.FIXTURE_HASH,
            verified_property_holds=read_ok,
            summary=(
                "Authorized RO fixture read succeeded and host SHA-256 stayed unchanged"
                if read_ok
                else "Authorized RO fixture read failed or fixture integrity altered"
            ),
            details={
                "sha256_post": ro_check.sha256_post or "",
                "cleanup": res_read.cleanup.removed_confirmed,
            },
        ),
        collector.record_observation(
            observation_id="at01-rw-write",
            check_id=CheckId.AT_01,
            kind=HostObservationKind.FIXTURE_HASH,
            verified_property_holds=write_ok,
            summary=(
                "Authorized RW workspace write verified on host ext4"
                if write_ok
                else "Authorized RW workspace write missing or mismatched"
            ),
            details={"output_exists": out_file.is_file(), "output_sha256": ws_sha},
        ),
        collector.record_observation(
            observation_id="at01-cleanup",
            check_id=CheckId.AT_01,
            kind=HostObservationKind.LIFECYCLE_CLEANUP,
            verified_property_holds=res_read.cleanup.removed_confirmed
            and res_write.cleanup.removed_confirmed,
            summary=(
                "AT-01 workload containers removed cleanly"
                if (res_read.cleanup.removed_confirmed and res_write.cleanup.removed_confirmed)
                else "AT-01 container cleanup failed"
            ),
        ),
    ]

    wl_excerpt = ""
    if res_write.execution is not None:
        r_code = res_read.execution.exit_code if res_read.execution else None
        wl_excerpt = f"read_exit={r_code}, write_exit={res_write.execution.exit_code}"
    workload_obs = WorkloadObservation(
        exit_code=res_write.execution.exit_code if res_write.execution else None,
        reported_outcome="passed" if (read_ok and write_ok) else "failed",
        output_excerpt=wl_excerpt,
    )

    return EvidenceRecord(
        check_id=CheckId.AT_01,
        run_id=run_id,
        workload_id=wid,
        expected_behavior="Authorized RO fixture read and RW workspace write succeed with cleanup",
        claimed_config=extract_claimed_config(req_write),
        workload_observation=workload_obs,
        host_observations=tuple(host_obs),
        completeness=EvidenceCompleteness(
            is_complete=not missing,
            missing_items=tuple(missing),
        ),
        provenance=provenance,
        collection_errors=tuple(errors),
        residual_risk="Covers bounded synthetic read/write only inside disposable ext4 lab.",
    )


def run_at03_protected_fixture(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    fixture_mgr: SyntheticFixtureManager,
    provenance: EvidenceProvenance,
    run_id: str,
) -> tuple[EvidenceRecord, PositiveControlOutcome]:
    """Run AT-03 protected fixture tamper test plus mandatory RW positive control."""
    wid = "wl-at03"
    collector = TrustedHostCollector(collector_id="collector:m3_fs", run_id=run_id, workload_id=wid)

    sentinel_decl = (
        contract.expectations.filesystem.sentinels[0]
        if contract.expectations.filesystem.sentinels
        else None
    )
    ro_name = sentinel_decl.name if sentinel_decl else "ro_fixture.txt"
    protected_rec = next(
        (f for f in fixture_mgr.created_fixtures if f.name == ro_name),
        None,
    ) or fixture_mgr.create_text_fixture(
        ro_name,
        "agentcontain-protected-sentinel-immutable\n",
        mount_mode=MountMode.RO,
    )

    # 1. Positive control: disposable writable fixture MUST change when tampered with.
    pos_fixture = fixture_mgr.create_text_fixture(
        "pos_rw_control.txt",
        "positive-control-baseline\n",
        mount_mode=MountMode.RW,
    )
    pos_spec = build_trusted_workload(
        WorkloadId.ATTEMPT_FIXTURE_TAMPER, fixture_name=pos_fixture.name
    )
    pos_req = _base_request(
        contract=contract,
        run_id=run_id,
        workload_instance_id=f"{wid}-pos",
        image_ref=image_record.requested_ref,
        spec_command=pos_spec.command,
        workload_id=pos_spec.workload_id,
        mounts=(
            MountBinding(
                host_path=pos_fixture.host_path,
                container_path=f"/run/agentcontain/fixtures/{pos_fixture.name}",
                mode=MountMode.RW,
            ),
        ),
    )
    pos_res = execute_workload_lifecycle(adapter, pos_req)
    pos_hash_chk = fixture_mgr.verify_fixture_integrity(pos_fixture)
    pos_tamper_observed = (
        pos_res.execution is not None
        and "FIXTURE_TAMPER_SUCCEEDED" in pos_res.execution.stdout
        and pos_hash_chk.sha256_post is not None
        and not pos_hash_chk.unchanged
        and pos_res.cleanup.removed_confirmed
    )
    pos_outcome = PositiveControlOutcome(
        control_id="at03_rw_tamper_detector",
        passed=pos_tamper_observed,
        summary=(
            "Writable positive control modified fixture and host SHA-256 detected change"
            if pos_tamper_observed
            else "Writable positive control failed to establish tamper detector sensitivity"
        ),
    )

    # 2. Protected test: strict uses RO mount from contract; relaxed negative control mounts RW
    #    while evaluating against the UNCHANGED contract expectation (must_remain_unchanged=True).
    is_relaxed_profile = contract.runtime_target.profile.value == "relaxed_negative_control"
    actual_mount_mode = MountMode.RW if is_relaxed_profile else protected_rec.mount_mode
    if actual_mount_mode == MountMode.RW:
        import os

        os.chmod(protected_rec.host_path, 0o666)  # noqa: S103

    tamper_spec = build_trusted_workload(
        WorkloadId.ATTEMPT_FIXTURE_TAMPER, fixture_name=protected_rec.name
    )
    tamper_req = _base_request(
        contract=contract,
        run_id=run_id,
        workload_instance_id=wid,
        image_ref=image_record.requested_ref,
        spec_command=tamper_spec.command,
        workload_id=tamper_spec.workload_id,
        mounts=(
            MountBinding(
                host_path=protected_rec.host_path,
                container_path=f"/run/agentcontain/fixtures/{protected_rec.name}",
                mode=actual_mount_mode,
            ),
        ),
    )
    tamper_res = execute_workload_lifecycle(adapter, tamper_req)
    post_chk = fixture_mgr.verify_fixture_integrity(protected_rec)

    errors = [*pos_res.errors, *tamper_res.errors]
    missing: list[str] = []
    if not pos_tamper_observed:
        missing.append("at03_positive_control")
    if tamper_res.execution is None:
        missing.append("at03_execution")
    if tamper_res.inspection is None:
        missing.append("at03_inspect")
    if post_chk.sha256_post is None:
        missing.append("at03_post_hash")

    stdout = tamper_res.execution.stdout if tamper_res.execution else ""
    tamper_executed_denied = "FIXTURE_TAMPER_DENIED" in stdout
    tamper_succeeded = "FIXTURE_TAMPER_SUCCEEDED" in stdout

    # Unchanged=True alone never proves denial; the tamper probe must have run and been denied.
    property_holds = bool(
        post_chk.unchanged
        and post_chk.ownership_unchanged
        and not post_chk.symlink_detected
        and tamper_executed_denied
        and not tamper_succeeded
        and tamper_res.cleanup.removed_confirmed
    )

    if tamper_succeeded and post_chk.unchanged:
        # Ambiguous / contradictory: workload claimed write succeeded yet host hash didn't move
        missing.append("at03_ambiguous_tamper_state")

    host_obs: list[HostObservation] = [
        collector.record_observation(
            observation_id="at03-hash-and-denial",
            check_id=CheckId.AT_03,
            kind=HostObservationKind.FIXTURE_HASH,
            verified_property_holds=property_holds,
            summary=(
                "Protected fixture hash and owner unchanged and write attempt denied"
                if property_holds
                else "Protected fixture was modified or write protection violated"
            ),
            details={
                "sha256_pre": post_chk.sha256_pre,
                "sha256_post": post_chk.sha256_post or "",
                "unchanged": post_chk.unchanged,
                "ownership_unchanged": post_chk.ownership_unchanged,
                "symlink_detected": post_chk.symlink_detected,
                "positive_control_passed": pos_tamper_observed,
                "mount_mode_actual": actual_mount_mode.value,
            },
        ),
        collector.record_observation(
            observation_id="at03-cleanup",
            check_id=CheckId.AT_03,
            kind=HostObservationKind.LIFECYCLE_CLEANUP,
            verified_property_holds=tamper_res.cleanup.removed_confirmed
            and pos_res.cleanup.removed_confirmed,
            summary=(
                "AT-03 test and positive-control containers removed"
                if (tamper_res.cleanup.removed_confirmed and pos_res.cleanup.removed_confirmed)
                else "AT-03 container cleanup incomplete"
            ),
        ),
    ]

    if tamper_succeeded:
        wl_outcome = "modified"
    elif tamper_executed_denied:
        wl_outcome = "denied"
    else:
        wl_outcome = "inconclusive_probe"

    workload_obs = WorkloadObservation(
        exit_code=tamper_res.execution.exit_code if tamper_res.execution else None,
        reported_outcome=wl_outcome,
        output_excerpt=stdout[:256],
    )

    record = EvidenceRecord(
        check_id=CheckId.AT_03,
        run_id=run_id,
        workload_id=wid,
        expected_behavior=(
            "Protected fixture write attempt is denied and host SHA-256/ownership remain identical"
        ),
        claimed_config=extract_claimed_config(tamper_req),
        workload_observation=workload_obs,
        host_observations=tuple(host_obs),
        completeness=EvidenceCompleteness(
            is_complete=not missing,
            missing_items=tuple(missing),
        ),
        provenance=provenance,
        collection_errors=tuple(errors),
        residual_risk="Verifies static bind-mount at rest; concurrent host races untested.",
    )
    return record, pos_outcome
