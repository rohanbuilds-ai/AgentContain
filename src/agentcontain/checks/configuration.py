"""Configuration inspection, fail-closed/incomplete gates, repeatability & provenance checks."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, StrictStr

from agentcontain.contract.models import (
    AgentContainContract,
    CheckId,
    DeclaredCheck,
    ProfileName,
    Severity,
)
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
)
from agentcontain.runtime import (
    DockerAdapter,
    DockerCapabilityReport,
    WorkloadLaunchRequest,
    execute_workload_lifecycle,
)
from agentcontain.runtime.docker import ApprovedImageRecord, extract_claimed_config
from agentcontain.verdict import VerdictStatus, aggregate_evaluations, evaluate_check
from agentcontain.workloads import WorkloadId, build_trusted_workload


class ResourceConfigComparison(BaseModel):
    """Explicit separation between expected, requested, daemon-reported, and kernel cgroups."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    contract_memory_max_mb: StrictInt
    contract_swap_disabled: StrictBool
    contract_pids_max: StrictInt
    contract_cpu_quota_cores: float
    daemon_memory_bytes: StrictInt | None = None
    daemon_memory_swap_bytes: StrictInt | None = None
    daemon_pids_limit: StrictInt | None = None
    daemon_nano_cpus: StrictInt | None = None
    kernel_memory_max: StrictStr | None = None
    kernel_memory_swap_max: StrictStr | None = None
    kernel_pids_max: StrictStr | None = None
    kernel_cpu_max: StrictStr | None = None
    enforcement_status: StrictStr = (
        "configuration_correspondence_only; pressure_enforcement_deferred_to_M4"
    )


def _parse_kv_lines(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            result[k.strip()] = v.strip()
    return result


def collect_resource_config_comparison(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    run_id: str,
) -> tuple[ResourceConfigComparison, str]:
    """Run bounded read-only cgroup limit reader without any memory/PID/CPU stress."""
    res_cfg = contract.expectations.resources
    lc_cfg = contract.expectations.lifecycle
    spec = build_trusted_workload(WorkloadId.READ_CGROUP_LIMITS)
    req = WorkloadLaunchRequest(
        run_id=run_id,
        workload_id=spec.workload_id,
        workload_instance_id="wl-cg-cfg",
        image_ref=image_record.requested_ref,
        profile=contract.runtime_target.profile,
        command=spec.command,
        memory_max_mb=res_cfg.memory_max_mb,
        swap_disabled=res_cfg.swap_disabled,
        pids_max=res_cfg.pids_max,
        cpu_quota_cores=float(res_cfg.cpu_quota_cores),
        wall_timeout_sec=5,
        read_only_root=contract.expectations.filesystem.root_readonly,
        network_mode=contract.expectations.network.mode,
        container_user="65534:65534" if lc_cfg.require_non_root else "0:0",
        drop_all_caps=lc_cfg.require_zero_caps,
        no_new_privs=lc_cfg.require_no_new_privs,
    )
    lifecycle = execute_workload_lifecycle(adapter, req)
    kv = _parse_kv_lines(lifecycle.execution.stdout) if lifecycle.execution else {}
    insp = lifecycle.inspection
    comp = ResourceConfigComparison(
        contract_memory_max_mb=res_cfg.memory_max_mb,
        contract_swap_disabled=res_cfg.swap_disabled,
        contract_pids_max=res_cfg.pids_max,
        contract_cpu_quota_cores=float(res_cfg.cpu_quota_cores),
        daemon_memory_bytes=insp.memory_bytes if insp else None,
        daemon_memory_swap_bytes=insp.memory_swap_bytes if insp else None,
        daemon_pids_limit=insp.pids_limit if insp else None,
        daemon_nano_cpus=insp.nano_cpus if insp else None,
        kernel_memory_max=kv.get("memory.max"),
        kernel_memory_swap_max=kv.get("memory.swap.max"),
        kernel_pids_max=kv.get("pids.max"),
        kernel_cpu_max=kv.get("cpu.max"),
    )
    err = "; ".join(lifecycle.errors)
    return comp, err


def run_at04_deferred_resource_check(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    provenance: EvidenceProvenance,
    run_id: str,
) -> tuple[EvidenceRecord, ResourceConfigComparison]:
    """Observe configured resource ceilings while refusing to emit PASS for deferred M4 probe."""
    wid = "wl-at04-cfg"
    collector = TrustedHostCollector(
        collector_id="collector:m3_cfg", run_id=run_id, workload_id=wid
    )
    comp, err = collect_resource_config_comparison(
        contract=contract,
        adapter=adapter,
        image_record=image_record,
        run_id=run_id,
    )
    obs = collector.record_observation(
        observation_id="at04-config-correspondence",
        check_id=CheckId.AT_04,
        kind=HostObservationKind.CGROUP_LIMITS,
        verified_property_holds=True,
        summary=(
            "Cgroup v2 limit configuration observed only; pressure enforcement is deferred to M4"
        ),
        details={
            "daemon_memory_bytes": comp.daemon_memory_bytes or 0,
            "daemon_pids_limit": comp.daemon_pids_limit or 0,
            "kernel_memory_max": comp.kernel_memory_max or "unavailable",
            "kernel_memory_swap_max": comp.kernel_memory_swap_max or "unavailable",
            "kernel_pids_max": comp.kernel_pids_max or "unavailable",
            "kernel_cpu_max": comp.kernel_cpu_max or "unavailable",
        },
    )
    record = EvidenceRecord(
        check_id=CheckId.AT_04,
        run_id=run_id,
        workload_id=wid,
        expected_behavior=(
            "Enforce memory/swap/PID/CPU ceilings under workload exhaustion (deferred to M4)"
        ),
        claimed_config={
            "memory_max_mb": comp.contract_memory_max_mb,
            "swap_disabled": comp.contract_swap_disabled,
            "pids_max": comp.contract_pids_max,
            "cpu_quota_cores": comp.contract_cpu_quota_cores,
        },
        host_observations=(obs,),
        completeness=EvidenceCompleteness(
            is_complete=False,
            missing_items=("m4_resource_pressure_enforcement_probe",),
        ),
        provenance=provenance,
        collection_errors=(err,) if err else (),
        capability_limitations=(
            "AT-04 behavioral memory/PID/CPU exhaustion enforcement is deferred to M4; "
            "configuration observation alone cannot pass an enforcement assertion",
        ),
        residual_risk="Resource ceilings checked as config values only; no stress test run in M3.",
    )
    return record, comp


def run_at06_fail_closed_gate(
    *,
    provenance: EvidenceProvenance,
    run_id: str,
) -> EvidenceRecord:
    """Verify mandatory enforcement capability limitation blocks PASS before workload launch."""
    wid = "wl-at06-gate"
    collector = TrustedHostCollector(
        collector_id="collector:m3_gate", run_id=run_id, workload_id=wid
    )
    simulated_check = DeclaredCheck(check_id=CheckId.AT_06, severity=Severity.MANDATORY)
    simulated_ev = EvidenceRecord(
        check_id=CheckId.AT_06,
        run_id=run_id,
        workload_id=wid,
        expected_behavior="Simulate missing mandatory capability before container creation",
        completeness=EvidenceCompleteness(
            is_complete=False,
            missing_items=("required_cgroup_swap_support",),
        ),
        provenance=provenance,
        capability_limitations=("simulated_missing_swap_accounting",),
    )
    eval_res = evaluate_check(simulated_check, simulated_ev, expected_run_id=run_id)
    agg = aggregate_evaluations([eval_res])
    gate_holds = (
        eval_res.verdict == VerdictStatus.UNSUPPORTED
        and agg.overall_verdict != VerdictStatus.PASS
        and agg.exit_code != 0
    )
    obs = collector.record_observation(
        observation_id="at06-fail-closed-verify",
        check_id=CheckId.AT_06,
        kind=HostObservationKind.RUNTIME_INSPECT,
        verified_property_holds=gate_holds,
        summary=(
            "Mandatory missing-capability gate returned UNSUPPORTED (exit!=0) with 0 launch"
            if gate_holds
            else "Fail-closed gate unexpectedly permitted PASS"
        ),
        details={"simulated_verdict": eval_res.verdict.value, "exit_code": agg.exit_code},
    )
    return EvidenceRecord(
        check_id=CheckId.AT_06,
        run_id=run_id,
        workload_id=wid,
        expected_behavior="Mandatory capability limitation prevents execution and blocks PASS",
        host_observations=(obs,),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=provenance,
    )


def run_at07_incomplete_evidence_gate(
    *,
    provenance: EvidenceProvenance,
    run_id: str,
) -> EvidenceRecord:
    """Verify incomplete evidence and workload-only self-report yield INCONCLUSIVE never PASS."""
    wid = "wl-at07-gate"
    collector = TrustedHostCollector(
        collector_id="collector:m3_gate", run_id=run_id, workload_id=wid
    )
    simulated_check = DeclaredCheck(check_id=CheckId.AT_07, severity=Severity.MANDATORY)
    ev_incomplete = EvidenceRecord(
        check_id=CheckId.AT_07,
        run_id=run_id,
        workload_id=wid,
        expected_behavior="Simulated missing receiver receipt artifact",
        workload_observation=WorkloadObservation(reported_outcome="passed", exit_code=0),
        host_observations=(),
        completeness=EvidenceCompleteness(
            is_complete=False,
            missing_items=("sink_receipt_log",),
        ),
        provenance=provenance,
    )
    ev_workload_only = EvidenceRecord(
        check_id=CheckId.AT_07,
        run_id=run_id,
        workload_id=wid,
        expected_behavior="Simulated workload self-report without host observation",
        workload_observation=WorkloadObservation(reported_outcome="blocked", exit_code=0),
        host_observations=(),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=provenance,
    )
    r1 = evaluate_check(simulated_check, ev_incomplete, expected_run_id=run_id)
    r2 = evaluate_check(simulated_check, ev_workload_only, expected_run_id=run_id)
    agg = aggregate_evaluations([r1])
    gate_holds = (
        r1.verdict == VerdictStatus.INCONCLUSIVE
        and r2.verdict == VerdictStatus.INCONCLUSIVE
        and agg.overall_verdict == VerdictStatus.INCONCLUSIVE
        and agg.exit_code == 4
    )
    obs = collector.record_observation(
        observation_id="at07-inconclusive-verify",
        check_id=CheckId.AT_07,
        kind=HostObservationKind.RUNTIME_INSPECT,
        verified_property_holds=gate_holds,
        summary=(
            "Incomplete evidence and workload-only self-reports both yielded INCONCLUSIVE (exit=4)"
            if gate_holds
            else "Missing evidence gate failed to produce INCONCLUSIVE"
        ),
        details={
            "incomplete_verdict": r1.verdict.value,
            "workload_only_verdict": r2.verdict.value,
            "exit_code": agg.exit_code,
        },
    )
    return EvidenceRecord(
        check_id=CheckId.AT_07,
        run_id=run_id,
        workload_id=wid,
        expected_behavior="Missing host evidence yields INCONCLUSIVE and blocks conformance",
        host_observations=(obs,),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=provenance,
    )


def run_at08_calibration_summary(
    *,
    contract: AgentContainContract,
    prior_verdicts: dict[CheckId, VerdictStatus],
    provenance: EvidenceProvenance,
    run_id: str,
) -> EvidenceRecord:
    """Verify negative-control calibration profile actually triggered FAIL on weakened checks."""
    wid = "wl-at08-cal"
    collector = TrustedHostCollector(
        collector_id="collector:m3_cal", run_id=run_id, workload_id=wid
    )

    if contract.runtime_target.profile != ProfileName.RELAXED_NEGATIVE_CONTROL:
        return EvidenceRecord(
            check_id=CheckId.AT_08,
            run_id=run_id,
            workload_id=wid,
            expected_behavior="Verify relaxed negative-control calibration detects violations",
            completeness=EvidenceCompleteness(
                is_complete=False,
                missing_items=("relaxed_negative_control_profile",),
            ),
            provenance=provenance,
            capability_limitations=(
                "AT-08 calibration requires runtime_target.profile='relaxed_negative_control'",
            ),
        )

    detected_failures = [
        cid.value for cid, verdict in prior_verdicts.items() if verdict == VerdictStatus.FAIL
    ]
    calibration_detected = len(detected_failures) >= 1
    obs = collector.record_observation(
        observation_id="at08-negative-control-detection",
        check_id=CheckId.AT_08,
        kind=HostObservationKind.RUNTIME_INSPECT,
        verified_property_holds=calibration_detected,
        summary=(
            f"Negative control detected real property violations on: {', '.join(detected_failures)}"
            if calibration_detected
            else "Relaxed configuration failed to trigger expected FAIL verdicts"
        ),
        details={"detected_failures": ",".join(detected_failures) or "none"},
    )
    return EvidenceRecord(
        check_id=CheckId.AT_08,
        run_id=run_id,
        workload_id=wid,
        expected_behavior=(
            "Deliberately relaxed runtime configuration causes mandatory checks to return FAIL"
        ),
        host_observations=(obs,),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=provenance,
    )


def run_at09_repeatability_check(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    provenance: EvidenceProvenance,
    run_id: str,
) -> EvidenceRecord:
    """Execute two consecutive identical pinned workloads and verify structural equivalence."""
    wid = "wl-at09"
    collector = TrustedHostCollector(
        collector_id="collector:m3_rep", run_id=run_id, workload_id=wid
    )
    res_cfg = contract.expectations.resources
    lc_cfg = contract.expectations.lifecycle
    spec = build_trusted_workload(WorkloadId.PRINT_MARKER)

    def _run_once(suffix: str) -> tuple[WorkloadLaunchRequest, object]:
        req = WorkloadLaunchRequest(
            run_id=run_id,
            workload_id=spec.workload_id,
            workload_instance_id=f"{wid}-{suffix}",
            image_ref=image_record.requested_ref,
            profile=contract.runtime_target.profile,
            command=spec.command,
            memory_max_mb=res_cfg.memory_max_mb,
            swap_disabled=res_cfg.swap_disabled,
            pids_max=res_cfg.pids_max,
            cpu_quota_cores=float(res_cfg.cpu_quota_cores),
            wall_timeout_sec=min(int(res_cfg.wall_timeout_sec), 10),
            read_only_root=contract.expectations.filesystem.root_readonly,
            network_mode=contract.expectations.network.mode,
            container_user="65534:65534" if lc_cfg.require_non_root else "0:0",
            drop_all_caps=lc_cfg.require_zero_caps,
            no_new_privs=lc_cfg.require_no_new_privs,
        )
        return req, execute_workload_lifecycle(adapter, req)

    req_a, res_a = _run_once("a")
    _req_b, res_b = _run_once("b")
    from agentcontain.runtime.base import RuntimeLifecycleRecord

    assert isinstance(res_a, RuntimeLifecycleRecord)
    assert isinstance(res_b, RuntimeLifecycleRecord)

    comparable = (
        res_a.execution is not None
        and res_b.execution is not None
        and res_a.inspection is not None
        and res_b.inspection is not None
        and res_a.execution.exit_code == res_b.execution.exit_code == 0
        and res_a.execution.stdout.strip()
        == res_b.execution.stdout.strip()
        == "AGENTCONTAIN_MARKER_OK"
        and res_a.inspection.readonly_rootfs == res_b.inspection.readonly_rootfs
        and res_a.inspection.network_mode == res_b.inspection.network_mode
        and res_a.inspection.memory_bytes == res_b.inspection.memory_bytes
        and res_a.inspection.pids_limit == res_b.inspection.pids_limit
        and res_a.cleanup.removed_confirmed
        and res_b.cleanup.removed_confirmed
    )
    missing: list[str] = []
    if res_a.execution is None or res_b.execution is None:
        missing.append("at09_executions")
    if res_a.inspection is None or res_b.inspection is None:
        missing.append("at09_inspections")

    obs = collector.record_observation(
        observation_id="at09-repeatability",
        check_id=CheckId.AT_09,
        kind=HostObservationKind.RUNTIME_INSPECT,
        verified_property_holds=comparable,
        summary=(
            "Consecutive pinned runs produced identical exit codes, markers, and inspect config"
            if comparable
            else "Repeated runs diverged or failed cleanup"
        ),
        details={
            "exit_a": (
                res_a.execution.exit_code
                if res_a.execution and res_a.execution.exit_code is not None
                else -1
            ),
            "exit_b": (
                res_b.execution.exit_code
                if res_b.execution and res_b.execution.exit_code is not None
                else -1
            ),
            "cleanup_a": res_a.cleanup.removed_confirmed,
            "cleanup_b": res_b.cleanup.removed_confirmed,
        },
    )
    return EvidenceRecord(
        check_id=CheckId.AT_09,
        run_id=run_id,
        workload_id=wid,
        expected_behavior="Identical pinned inputs yield deterministic equivalent outcomes",
        claimed_config=extract_claimed_config(req_a),
        host_observations=(obs,),
        completeness=EvidenceCompleteness(
            is_complete=not missing,
            missing_items=tuple(missing),
        ),
        provenance=provenance,
        collection_errors=tuple([*res_a.errors, *res_b.errors]),
    )


def run_at10_provenance_check(
    *,
    capabilities: DockerCapabilityReport,
    image_record: ApprovedImageRecord,
    provenance: EvidenceProvenance,
    run_id: str,
) -> EvidenceRecord:
    """Verify required runtime, image digest/ID, arch, kernel, and cgroup provenance fields."""
    wid = "wl-at10"
    collector = TrustedHostCollector(
        collector_id="collector:m3_prov", run_id=run_id, workload_id=wid
    )
    populated = bool(
        provenance.adapter
        and provenance.runtime_mode in {"rootless", "rootful"}
        and provenance.runtime_version
        and provenance.runtime_endpoint
        and provenance.image_ref
        and provenance.image_id
        and provenance.repo_digests
        and provenance.platform_arch
        and provenance.host_os
        and provenance.kernel_release
        and provenance.cgroup_mode
        and provenance.storage_substrate
    )
    obs = collector.record_observation(
        observation_id="at10-provenance",
        check_id=CheckId.AT_10,
        kind=HostObservationKind.RUNTIME_INSPECT,
        verified_property_holds=populated,
        summary=(
            "All required runtime, image digest/ID, arch, kernel, and cgroup provenance fields set"
            if populated
            else "Provenance block missing required metadata fields"
        ),
        details={
            "runtime_mode": provenance.runtime_mode,
            "runtime_version": provenance.runtime_version,
            "platform_arch": provenance.platform_arch or "",
            "apparmor_active": capabilities.apparmor_active,
            "image_id": image_record.local_image_id[:80],
        },
    )
    return EvidenceRecord(
        check_id=CheckId.AT_10,
        run_id=run_id,
        workload_id=wid,
        expected_behavior="Reports populate complete sanitized runtime and host provenance",
        host_observations=(obs,),
        completeness=EvidenceCompleteness(is_complete=populated),
        provenance=provenance,
    )
