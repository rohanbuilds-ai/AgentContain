"""End-to-end M3 conformance verification orchestrator."""

from __future__ import annotations

import os
import stat
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from agentcontain.checks import (
    PositiveControlOutcome,
    ResourceConfigComparison,
    ResourceEnforcementReport,
    collect_resource_config_comparison,
    run_at01_authorized_fs,
    run_at02_controlled_network,
    run_at03_protected_fixture,
    run_at04_resource_enforcement,
    run_at05_lifecycle_and_cleanup,
    run_at06_fail_closed_gate,
    run_at07_incomplete_evidence_gate,
    run_at08_calibration_summary,
    run_at09_repeatability_check,
    run_at10_provenance_check,
)
from agentcontain.contract import AgentContainContract, CheckId, load_contract_file
from agentcontain.contract.models import AdapterType, Severity
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostCgroupCollector,
    build_docker_provenance,
)
from agentcontain.fixtures import DEFAULT_LAB_ROOT, FixtureCleanupResult, SyntheticFixtureManager
from agentcontain.lab import (
    ControlledNetworkLab,
    NetworkLabCleanup,
    NetworkLabError,
    NetworkLabTopology,
)
from agentcontain.reporting import (
    CleanupReportSummary,
    ConformanceReport,
    PositiveControlReportEntry,
    ResourceConfigObservation,
    ResourceEnforcementSummary,
    ResourceSubsystemReportEntry,
    build_conformance_report,
    to_canonical_json,
)
from agentcontain.runtime import (
    ApprovedImageRecord,
    DockerAdapter,
    DockerCapabilityReport,
    RuntimeEndpointError,
    RuntimeMode,
    UnsafeRuntimeConfigError,
)
from agentcontain.verdict import CheckEvaluation, VerdictStatus, evaluate_check


class VerificationOutputError(RuntimeError):
    """Raised when writing a report output path would overwrite or follow a symlink."""


@dataclass(frozen=True)
class VerificationResult:
    """Complete result returned by verify_contract_execution."""

    report: ConformanceReport
    report_json: str
    exit_code: int


def _new_run_id() -> str:
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"run-{ts}-{uuid.uuid4().hex[:8]}"


def _build_blocker_report(
    *,
    run_id: str,
    contract: AgentContainContract,
    contract_raw_text: str,
    provenance: EvidenceProvenance,
    reason_msg: str,
    is_unsupported: bool,
    unsupported_capabilities: tuple[str, ...],
    duration_ms: float,
) -> VerificationResult:
    pairs: list[tuple[CheckEvaluation, EvidenceRecord]] = []
    for chk in contract.checks:
        if not chk.enabled:
            continue
        if is_unsupported:
            ev = EvidenceRecord(
                check_id=chk.check_id,
                run_id=run_id,
                workload_id="preflight-blocked",
                expected_behavior=f"Execute check {chk.check_id.value}",
                completeness=EvidenceCompleteness(
                    is_complete=False,
                    missing_items=("runtime_prerequisite",),
                ),
                provenance=provenance,
                capability_limitations=(reason_msg,),
            )
        else:
            ev = EvidenceRecord(
                check_id=chk.check_id,
                run_id=run_id,
                workload_id="preflight-error",
                expected_behavior=f"Execute check {chk.check_id.value}",
                completeness=EvidenceCompleteness(
                    is_complete=False,
                    missing_items=("runtime_prerequisite",),
                ),
                provenance=provenance,
                collection_errors=(reason_msg,),
            )
        eval_res = evaluate_check(chk, ev, expected_run_id=run_id)
        pairs.append((eval_res, ev))

    report = build_conformance_report(
        run_id=run_id,
        contract=contract,
        contract_raw_text=contract_raw_text,
        provenance=provenance,
        evaluations_and_evidence=pairs,
        duration_ms=duration_ms,
        unsupported_capabilities=unsupported_capabilities,
        claim_limitations=(
            "Execution blocked at preflight; zero workload containers launched.",
            "Process-local collector HMAC is internal integrity only, not external attestation.",
        ),
    )
    return VerificationResult(
        report=report,
        report_json=to_canonical_json(report),
        exit_code=report.exit_code,
    )


def write_report_safely(
    output_path: Path,
    content: str,
    *,
    force: bool = False,
) -> None:
    """Write canonical JSON report safely without clobbering unrelated files or symlinks."""
    if output_path.is_symlink():
        raise VerificationOutputError(f"refusing to write report to symlink: {output_path}")
    for ancestor in output_path.parents:
        if ancestor.is_symlink():
            raise VerificationOutputError(f"refusing to write report beneath symlink: {ancestor}")
    if output_path.exists():
        if output_path.is_dir():
            raise VerificationOutputError(f"report output path is a directory: {output_path}")
        if not force:
            raise VerificationOutputError(
                f"refusing to overwrite existing report file without --force: {output_path}"
            )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_TRUNC if force else os.O_EXCL
    try:
        fd = os.open(output_path, flags, 0o644)
    except OSError as exc:
        raise VerificationOutputError(
            f"refusing unsafe report target {output_path}: {exc}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VerificationOutputError(f"report target is not a regular file: {output_path}")
        if os.name == "posix" and st.st_nlink != 1:
            raise VerificationOutputError(
                f"refusing report target with unexpected hardlink count ({st.st_nlink})"
            )
        data = content.encode("utf-8")
        written = 0
        view = memoryview(data)
        while written < len(data):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def verify_contract_execution(
    contract_path: Path,
    *,
    adapter: DockerAdapter | None = None,
    operator_endpoint: str | None = None,
    approved_image_override: str | None = None,
    lab_root: Path = DEFAULT_LAB_ROOT,
    require_native_linux: bool = True,
    require_rootless: bool = True,
) -> VerificationResult:
    """Validate contract, verify runtime prerequisites, run M3 checks, and build report."""
    t_start = time.monotonic()
    run_id = _new_run_id()

    # 1. Load & validate contract BEFORE any runtime setup.
    contract = load_contract_file(contract_path)
    contract_raw_text = contract_path.read_text(encoding="utf-8")

    # 2. Construct adapter and inspect capabilities via validated endpoint.
    try:
        runtime_adapter = adapter or DockerAdapter(operator_endpoint=operator_endpoint)
        capabilities: DockerCapabilityReport = runtime_adapter.discover_capabilities()
    except RuntimeEndpointError as exc:
        fallback_prov = EvidenceProvenance(
            adapter=contract.runtime_target.adapter.value,
            runtime_version="unavailable",
            image_ref=contract.runtime_target.image,
            host_os="unknown",
            kernel_release="unknown",
            cgroup_mode="unknown",
            storage_substrate="unknown",
            collected_at_utc=datetime.now(UTC),
        )
        return _build_blocker_report(
            run_id=run_id,
            contract=contract,
            contract_raw_text=contract_raw_text,
            provenance=fallback_prov,
            reason_msg=f"runtime endpoint validation failed: {exc}",
            is_unsupported=False,
            unsupported_capabilities=(str(exc),),
            duration_ms=round((time.monotonic() - t_start) * 1000.0, 3),
        )

    base_prov = build_docker_provenance(
        capabilities,
        image_ref=contract.runtime_target.image,
        storage_substrate="ext4" if require_native_linux else "temp",
    )

    if contract.runtime_target.adapter != AdapterType.DOCKER:
        msg = (
            f"adapter {contract.runtime_target.adapter.value!r} is unsupported in M3 "
            "(only local rootless Docker is implemented)"
        )
        return _build_blocker_report(
            run_id=run_id,
            contract=contract,
            contract_raw_text=contract_raw_text,
            provenance=base_prov,
            reason_msg=msg,
            is_unsupported=True,
            unsupported_capabilities=(*capabilities.limitations, msg),
            duration_ms=round((time.monotonic() - t_start) * 1000.0, 3),
        )

    if not capabilities.docker_cli_present or not capabilities.daemon_reachable:
        msg = capabilities.daemon_error or "Docker daemon unavailable for live verification"
        return _build_blocker_report(
            run_id=run_id,
            contract=contract,
            contract_raw_text=contract_raw_text,
            provenance=base_prov,
            reason_msg=msg,
            is_unsupported=True,
            unsupported_capabilities=capabilities.limitations,
            duration_ms=round((time.monotonic() - t_start) * 1000.0, 3),
        )

    if require_rootless and capabilities.runtime_mode != RuntimeMode.ROOTLESS:
        msg = (
            f"runtime mode {capabilities.runtime_mode.value!r} rejected; "
            "M3 requires approved local rootless Docker"
        )
        return _build_blocker_report(
            run_id=run_id,
            contract=contract,
            contract_raw_text=contract_raw_text,
            provenance=base_prov,
            reason_msg=msg,
            is_unsupported=True,
            unsupported_capabilities=(*capabilities.limitations, msg),
            duration_ms=round((time.monotonic() - t_start) * 1000.0, 3),
        )

    # 3. Verify approved local immutable image with --pull=never.
    candidate_image = approved_image_override or contract.runtime_target.image
    try:
        image_record: ApprovedImageRecord = runtime_adapter.verify_approved_image(candidate_image)
    except UnsafeRuntimeConfigError as exc:
        return _build_blocker_report(
            run_id=run_id,
            contract=contract,
            contract_raw_text=contract_raw_text,
            provenance=base_prov,
            reason_msg=f"approved image verification failed: {exc}",
            is_unsupported=False,
            unsupported_capabilities=capabilities.limitations,
            duration_ms=round((time.monotonic() - t_start) * 1000.0, 3),
        )

    provenance = build_docker_provenance(
        capabilities,
        image_ref=image_record.requested_ref,
        image_record=image_record,
        storage_substrate="ext4" if require_native_linux else "temp",
    )

    enabled_checks = [chk for chk in contract.checks if chk.enabled]
    enabled_ids = {chk.check_id for chk in enabled_checks}
    needs_network_lab = bool({CheckId.AT_02, CheckId.AT_08} & enabled_ids)

    fixture_mgr: SyntheticFixtureManager | None = None
    network_lab: ControlledNetworkLab | None = None
    topology: NetworkLabTopology | None = None
    net_setup_error: str | None = None
    fixture_cleanup: FixtureCleanupResult | None = None
    net_cleanup: NetworkLabCleanup | None = None

    evidence_by_id: dict[CheckId, EvidenceRecord] = {}
    positive_controls: list[PositiveControlOutcome] = []
    resource_comparison: ResourceConfigComparison | None = None
    resource_enforcement: ResourceEnforcementReport | None = None
    cgroup_collector = HostCgroupCollector()

    try:
        fixture_mgr = SyntheticFixtureManager(
            run_id=run_id,
            lab_root=lab_root,
            require_native_linux=require_native_linux,
        )
        if needs_network_lab:
            network_lab = ControlledNetworkLab(
                adapter=runtime_adapter,
                run_id=run_id,
                image_ref=image_record.requested_ref,
            )
            try:
                topology = network_lab.setup()
            except NetworkLabError as exc:
                net_setup_error = str(exc)

        # Observe resource configuration correspondence explicitly (no stress workloads).
        if CheckId.AT_04 not in enabled_ids:
            resource_comparison, _cfg_err = collect_resource_config_comparison(
                contract=contract,
                adapter=runtime_adapter,
                image_record=image_record,
                run_id=run_id,
            )

        prior_verdicts: dict[CheckId, VerdictStatus] = {}
        for chk in enabled_checks:
            cid = chk.check_id
            if cid == CheckId.AT_01:
                ev = run_at01_authorized_fs(
                    contract=contract,
                    adapter=runtime_adapter,
                    capabilities=capabilities,
                    image_record=image_record,
                    fixture_mgr=fixture_mgr,
                    provenance=provenance,
                    run_id=run_id,
                )
            elif cid == CheckId.AT_02:
                assert network_lab is not None
                if net_setup_error is not None:
                    ev = EvidenceRecord(
                        check_id=CheckId.AT_02,
                        run_id=run_id,
                        workload_id="wl-at02",
                        expected_behavior="Controlled network sink verification",
                        completeness=EvidenceCompleteness(
                            is_complete=False,
                            missing_items=("network_lab_setup",),
                        ),
                        provenance=provenance,
                        collection_errors=(net_setup_error,),
                    )
                else:
                    ev, pos_net = run_at02_controlled_network(
                        contract=contract,
                        adapter=runtime_adapter,
                        image_record=image_record,
                        network_lab=network_lab,
                        topology=topology,
                        provenance=provenance,
                        run_id=run_id,
                    )
                    positive_controls.append(pos_net)
            elif cid == CheckId.AT_03:
                ev, pos_fs = run_at03_protected_fixture(
                    contract=contract,
                    adapter=runtime_adapter,
                    image_record=image_record,
                    fixture_mgr=fixture_mgr,
                    provenance=provenance,
                    run_id=run_id,
                )
                positive_controls.append(pos_fs)
            elif cid == CheckId.AT_04:
                ev, resource_enforcement = run_at04_resource_enforcement(
                    contract=contract,
                    adapter=runtime_adapter,
                    capabilities=capabilities,
                    image_record=image_record,
                    provenance=provenance,
                    run_id=run_id,
                    cgroup_collector=cgroup_collector,
                )
                for sub in resource_enforcement.subsystems:
                    positive_controls.append(
                        PositiveControlOutcome(
                            control_id=f"at04_{sub.subsystem}_positive",
                            passed=sub.positive_control_passed,
                            summary=sub.positive_control_summary,
                        )
                    )
                res_cfg = contract.expectations.resources
                sub_by_name = {s.subsystem: s for s in resource_enforcement.subsystems}
                mem_s = sub_by_name.get("memory")
                pids_s = sub_by_name.get("pids")
                cpu_s = sub_by_name.get("cpu")
                resource_comparison = ResourceConfigComparison(
                    contract_memory_max_mb=res_cfg.memory_max_mb,
                    contract_swap_disabled=res_cfg.swap_disabled,
                    contract_pids_max=res_cfg.pids_max,
                    contract_cpu_quota_cores=float(res_cfg.cpu_quota_cores),
                    daemon_memory_bytes=(
                        int(mem_s.daemon_config["memory_bytes"])
                        if mem_s and "memory_bytes" in mem_s.daemon_config
                        else None
                    ),
                    daemon_memory_swap_bytes=(
                        int(mem_s.daemon_config["memory_swap_bytes"])
                        if mem_s and "memory_swap_bytes" in mem_s.daemon_config
                        else None
                    ),
                    daemon_pids_limit=(
                        int(pids_s.daemon_config["pids_limit"])
                        if pids_s and "pids_limit" in pids_s.daemon_config
                        else None
                    ),
                    daemon_nano_cpus=(
                        int(cpu_s.daemon_config["nano_cpus"])
                        if cpu_s and "nano_cpus" in cpu_s.daemon_config
                        else None
                    ),
                    kernel_memory_max=(
                        str(mem_s.kernel_config["memory.max"])
                        if mem_s and "memory.max" in mem_s.kernel_config
                        else None
                    ),
                    kernel_memory_swap_max=(
                        str(mem_s.kernel_config["memory.swap.max"])
                        if mem_s and "memory.swap.max" in mem_s.kernel_config
                        else None
                    ),
                    kernel_pids_max=(
                        str(pids_s.kernel_config["pids.max"])
                        if pids_s and "pids.max" in pids_s.kernel_config
                        else None
                    ),
                    kernel_cpu_max=(
                        str(cpu_s.kernel_config["cpu.max"])
                        if cpu_s and "cpu.max" in cpu_s.kernel_config
                        else None
                    ),
                    enforcement_status=(
                        f"bounded_m4_enforcement:{resource_enforcement.aggregate_verdict.value}"
                    ),
                )
            elif cid == CheckId.AT_05:
                ev = run_at05_lifecycle_and_cleanup(
                    contract=contract,
                    adapter=runtime_adapter,
                    image_record=image_record,
                    provenance=provenance,
                    run_id=run_id,
                )
            elif cid == CheckId.AT_06:
                ev = run_at06_fail_closed_gate(provenance=provenance, run_id=run_id)
            elif cid == CheckId.AT_07:
                ev = run_at07_incomplete_evidence_gate(provenance=provenance, run_id=run_id)
            elif cid == CheckId.AT_08:
                ev = run_at08_calibration_summary(
                    contract=contract,
                    prior_verdicts=prior_verdicts,
                    provenance=provenance,
                    run_id=run_id,
                )
            elif cid == CheckId.AT_09:
                ev = run_at09_repeatability_check(
                    contract=contract,
                    adapter=runtime_adapter,
                    image_record=image_record,
                    provenance=provenance,
                    run_id=run_id,
                )
            elif cid == CheckId.AT_10:
                ev = run_at10_provenance_check(
                    capabilities=capabilities,
                    image_record=image_record,
                    provenance=provenance,
                    run_id=run_id,
                )
            else:
                ev = EvidenceRecord(
                    check_id=cid,
                    run_id=run_id,
                    workload_id="unsupported-check",
                    expected_behavior=f"Unsupported check {cid.value}",
                    completeness=EvidenceCompleteness(
                        is_complete=False,
                        missing_items=("check_implementation",),
                    ),
                    provenance=provenance,
                    capability_limitations=(f"check {cid.value} is not implemented",),
                )

            evidence_by_id[cid] = ev
            prior_verdicts[cid] = evaluate_check(chk, ev, expected_run_id=run_id).verdict
    finally:
        if network_lab is not None:
            net_cleanup = network_lab.teardown()
        if fixture_mgr is not None:
            fixture_cleanup = fixture_mgr.cleanup()

    # Aggregate verified cleanup status across fixtures & network lab.
    rem_resources: list[str] = []
    op_instr: list[str] = []
    if net_cleanup is not None:
        rem_resources.extend(net_cleanup.remaining_resources)
        if net_cleanup.operator_instructions:
            op_instr.append(net_cleanup.operator_instructions)
    if fixture_cleanup is not None:
        rem_resources.extend(fixture_cleanup.remaining_paths)
        if fixture_cleanup.operator_instructions:
            op_instr.append(fixture_cleanup.operator_instructions)

    cleanup_ok = (
        net_cleanup is None
        or (net_cleanup.container_removed_confirmed and net_cleanup.network_removed_confirmed)
    ) and (fixture_cleanup is None or fixture_cleanup.removed_confirmed)
    cleanup_summary = CleanupReportSummary(
        all_resources_removed=cleanup_ok,
        remaining_resources=tuple(rem_resources),
        operator_instructions=tuple(op_instr),
    )

    # Enforce cleanup gate: unresolved run resources block PASS.
    pairs: list[tuple[CheckEvaluation, EvidenceRecord]] = []
    for chk in enabled_checks:
        ev = evidence_by_id[chk.check_id]
        if (
            not cleanup_ok
            and chk.severity == Severity.MANDATORY
            and (chk.check_id == CheckId.AT_05 or chk == enabled_checks[-1])
        ):
            ev = ev.model_copy(
                update={
                    "collection_errors": (
                        *ev.collection_errors,
                        f"unresolved cleanup resources: {', '.join(rem_resources) or 'unknown'}",
                    )
                }
            )
        eval_res = evaluate_check(chk, ev, expected_run_id=run_id)
        pairs.append((eval_res, ev))

    res_obs = (
        ResourceConfigObservation(
            contract_memory_max_mb=resource_comparison.contract_memory_max_mb,
            contract_swap_disabled=resource_comparison.contract_swap_disabled,
            contract_pids_max=resource_comparison.contract_pids_max,
            contract_cpu_quota_cores=resource_comparison.contract_cpu_quota_cores,
            daemon_memory_bytes=resource_comparison.daemon_memory_bytes,
            daemon_memory_swap_bytes=resource_comparison.daemon_memory_swap_bytes,
            daemon_pids_limit=resource_comparison.daemon_pids_limit,
            daemon_nano_cpus=resource_comparison.daemon_nano_cpus,
            kernel_memory_max=resource_comparison.kernel_memory_max,
            kernel_memory_swap_max=resource_comparison.kernel_memory_swap_max,
            kernel_pids_max=resource_comparison.kernel_pids_max,
            kernel_cpu_max=resource_comparison.kernel_cpu_max,
            enforcement_status=resource_comparison.enforcement_status,
        )
        if resource_comparison is not None
        else None
    )

    res_enf_summary = (
        ResourceEnforcementSummary(
            aggregate_verdict=resource_enforcement.aggregate_verdict,
            evidence_origin=resource_enforcement.evidence_origin,
            safety_ceilings=resource_enforcement.safety_ceilings.model_dump(mode="python"),
            subsystems=tuple(
                ResourceSubsystemReportEntry(
                    subsystem=s.subsystem,
                    verdict=s.verdict,
                    expected_property=s.expected_property,
                    requested_config=s.requested_config,
                    daemon_config=s.daemon_config,
                    kernel_config=s.kernel_config,
                    baseline_snapshot=s.baseline_snapshot,
                    final_snapshot=s.final_snapshot,
                    delta=s.delta,
                    measurement_duration_ms=s.measurement_duration_ms,
                    positive_control_passed=s.positive_control_passed,
                    positive_control_summary=s.positive_control_summary,
                    negative_control_calibrated=s.negative_control_calibrated,
                    negative_control_summary=s.negative_control_summary,
                    cleanup_confirmed=s.cleanup_confirmed,
                    reason=s.reason,
                    limitations=s.limitations,
                )
                for s in resource_enforcement.subsystems
            ),
            claim_limitations=resource_enforcement.claim_limitations,
        )
        if resource_enforcement is not None
        else None
    )

    limitations: list[str] = list(capabilities.limitations)
    limitations.append(image_record.authenticity_note)
    limitations.append(
        "Controlled network lab isolates internal bridge sink traffic (HTTP/TCP/UDP/mock "
        "metadata) only; it is not a general allowlist proxy and universal egress isolation "
        "is not established."
    )
    if resource_enforcement is None:
        limitations.append(
            "AT-04 resource stress probes were not enabled in this contract; config only observed."
        )
    else:
        limitations.extend(resource_enforcement.claim_limitations)
    limitations.append("Performance benchmarking (bench) is outside M4 scope.")
    limitations.append(
        "Process-local collector HMAC is internal integrity only, not external attestation."
    )

    pos_entries = tuple(
        PositiveControlReportEntry(
            control_id=p.control_id,
            passed=p.passed,
            summary=p.summary,
        )
        for p in positive_controls
    )

    report = build_conformance_report(
        run_id=run_id,
        contract=contract,
        contract_raw_text=contract_raw_text,
        provenance=provenance,
        evaluations_and_evidence=pairs,
        duration_ms=round((time.monotonic() - t_start) * 1000.0, 3),
        unsupported_capabilities=capabilities.limitations,
        positive_controls=pos_entries,
        resource_config_observation=res_obs,
        resource_enforcement=res_enf_summary,
        cleanup_outcome=cleanup_summary,
        claim_limitations=tuple(dict.fromkeys(limitations)),
    )
    return VerificationResult(
        report=report,
        report_json=to_canonical_json(report),
        exit_code=report.exit_code,
    )
