"""Reproducible M5 benchmark suite runners, safety gates, and CSV export."""

from __future__ import annotations

import csv
import hashlib
import io
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from agentcontain.benchmarking.metrics import (
    collect_benchmark_environment,
    compute_source_checkpoint,
    elapsed_ms,
    now_ns,
)
from agentcontain.benchmarking.models import (
    BENCH_EXIT_COMPLETED,
    BENCH_EXIT_INCOMPLETE_OR_FAILED,
    BENCH_EXIT_PREREQUISITE,
    BenchmarkConfig,
    BenchmarkEnvironment,
    BenchmarkFailureRecord,
    BenchmarkReport,
    BenchmarkStatus,
    BenchmarkSuiteId,
    CleanupBenchmarkSummary,
    LifecycleTimingSample,
    OverheadComparisonSample,
    RepeatabilityAggregateSummary,
    RepeatabilitySample,
    StatisticalSummary,
)
from agentcontain.benchmarking.statistics import compute_statistical_summary
from agentcontain.checks.safety import (
    MIN_HOST_AVAILABLE_MEMORY_MB,
    ResourceSafetyViolationError,
    check_host_resource_headroom,
    validate_resource_experiment_safety,
)
from agentcontain.contract import (
    AgentContainContract,
    CheckId,
    ContractValidationError,
    load_contract_file,
)
from agentcontain.contract.models import MountMode
from agentcontain.evidence.models import redact_sensitive_text
from agentcontain.fixtures import SyntheticFixtureManager
from agentcontain.orchestration.verifier import VerificationResult, verify_contract_execution
from agentcontain.reporting import to_canonical_json
from agentcontain.runtime import (
    ApprovedImageRecord,
    DockerAdapter,
    DockerCapabilityReport,
    MountBinding,
    RuntimeEndpointError,
    RuntimeMode,
    RuntimeOperationError,
    UnsafeRuntimeConfigError,
    WorkloadLaunchRequest,
    execute_workload_lifecycle,
)
from agentcontain.workloads import WorkloadId, build_trusted_workload


def _new_bench_id() -> str:
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"bench-{ts}-{uuid.uuid4().hex[:8]}"


def _base_claim_limitations(*, allow_resource_experiments: bool) -> list[str]:
    notes = [
        "Benchmarks were executed on a single local host and rootless Docker daemon; "
        "results do not generalize across hardware, cloud nodes, or non-Docker runtimes.",
        "Synthetic Alpine workloads isolate framework phases cleanly and do not model "
        "general LLM inference loops or multi-container production applications.",
        "P95 statistics are intentionally omitted (null) whenever sample count n < 20.",
        "mock_dns_blocked (AT-05) remains UNSUPPORTED on unmodified alpine:3.24.4 BusyBox "
        "and is excluded from performance timing as an unsupported control.",
    ]
    if not allow_resource_experiments:
        notes.append(
            "Resource-pressure repeatability (AT-04) was disabled because "
            "--allow-resource-experiments was not specified."
        )
    return notes


def _build_blocked_report(
    *,
    bench_id: str,
    config: BenchmarkConfig,
    contract_name: str | None,
    contract_sha256: str | None,
    environment: BenchmarkEnvironment,
    error_code: str,
    message: str,
) -> BenchmarkReport:
    return BenchmarkReport(
        benchmark_run_id=bench_id,
        suite=config.suite,
        benchmark_status=BenchmarkStatus.BLOCKED_PREREQUISITE,
        exit_code=BENCH_EXIT_PREREQUISITE,
        created_at_utc=datetime.now(UTC).isoformat(),
        contract_path=config.contract_path,
        contract_name=contract_name,
        contract_sha256=contract_sha256,
        source_checkpoint_sha256=environment.source_checkpoint_sha256,
        config=config,
        environment=environment,
        cleanup_summary=CleanupBenchmarkSummary(
            iterations_checked=0,
            all_clean=True,
            leftover_detections=0,
            aborted_on_cleanup_failure=False,
        ),
        failures=(
            BenchmarkFailureRecord(
                iteration=None,
                phase="preflight",
                error_code=error_code,
                message=redact_sensitive_text(message),
            ),
        ),
        claim_limitations=tuple(
            _base_claim_limitations(allow_resource_experiments=config.allow_resource_experiments)
        ),
    )


def _contract_requires_resource_experiments(contract: AgentContainContract) -> bool:
    return any(chk.enabled and chk.check_id == CheckId.AT_04 for chk in contract.checks)


def _validate_contract_headroom_and_ceilings(contract: AgentContainContract) -> str | None:
    """Ensure resource-enabled benchmark contracts stay within hard M4 ceilings and headroom."""
    res = contract.expectations.resources
    try:
        validate_resource_experiment_safety(
            container_memory_mb=res.memory_max_mb,
            pids_limit=res.pids_max,
            cpu_quota_cores=float(res.cpu_quota_cores),
            wall_timeout_sec=min(int(res.wall_timeout_sec), 15),
            swap_disabled=res.swap_disabled,
            network_none=(contract.expectations.network.mode.value == "none"),
            read_only_root=contract.expectations.filesystem.root_readonly,
            privileged=False,
        )
    except ResourceSafetyViolationError as exc:
        return f"resource safety ceiling violation: {exc}"
    headroom = check_host_resource_headroom(min_available_mb=MIN_HOST_AVAILABLE_MEMORY_MB)
    if not headroom.sufficient:
        return headroom.reason
    return None


def _build_hardened_request(
    *,
    contract: AgentContainContract,
    run_id: str,
    workload_instance_id: str,
    image_ref: str,
    workload_id: WorkloadId,
    command: tuple[str, ...],
    mounts: tuple[MountBinding, ...] = (),
) -> WorkloadLaunchRequest:
    res = contract.expectations.resources
    lc = contract.expectations.lifecycle
    return WorkloadLaunchRequest(
        run_id=run_id,
        workload_id=workload_id,
        workload_instance_id=workload_instance_id,
        image_ref=image_ref,
        profile=contract.runtime_target.profile,
        command=command,
        mounts=mounts,
        memory_max_mb=min(res.memory_max_mb, 128),
        swap_disabled=res.swap_disabled,
        pids_max=min(res.pids_max, 32),
        cpu_quota_cores=min(float(res.cpu_quota_cores), 1.0),
        wall_timeout_sec=min(int(res.wall_timeout_sec), 15),
        read_only_root=contract.expectations.filesystem.root_readonly,
        network_mode=contract.expectations.network.mode,
        container_user="65534:65534" if lc.require_non_root else "0:0",
        drop_all_caps=lc.require_zero_caps,
        no_new_privs=lc.require_no_new_privs,
    )


def _run_single_lifecycle_probe(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_ref: str,
    lab_root: Path,
    require_native_linux: bool,
    run_id: str,
    workload_id: WorkloadId,
    iteration: int,
    is_warmup: bool,
) -> LifecycleTimingSample:
    """Measure non-overlapping setup, create, start, wait, inspect, remove, cleanup phases."""
    t_total_0 = now_ns()
    fixture_setup_ms: float | None = None
    create_ms: float | None = None
    start_ms: float | None = None
    wait_ms: float | None = None
    inspect_ms: float | None = None
    remove_ms: float | None = None
    fixture_cleanup_ms: float | None = None
    exit_code: int | None = None
    cleanup_ok = False
    error_code: str | None = None
    error_msg: str | None = None

    fixture_mgr: SyntheticFixtureManager | None = None
    handle = None
    try:
        t0 = now_ns()
        fixture_mgr = SyntheticFixtureManager(
            run_id=run_id,
            lab_root=lab_root,
            require_native_linux=require_native_linux,
        )
        mounts: tuple[MountBinding, ...] = ()
        if workload_id == WorkloadId.WRITE_WORKSPACE:
            ws_dir = fixture_mgr.create_writable_workspace()
            mounts = (
                MountBinding(
                    host_path=ws_dir,
                    container_path="/run/agentcontain/workspace",
                    mode=MountMode.RW,
                ),
            )
        spec = build_trusted_workload(workload_id)
        req = _build_hardened_request(
            contract=contract,
            run_id=run_id,
            workload_instance_id=f"bench-{workload_id.value}-{iteration}",
            image_ref=image_ref,
            workload_id=workload_id,
            command=spec.command,
            mounts=mounts,
        )
        fixture_setup_ms = elapsed_ms(t0, now_ns())

        t_create = now_ns()
        handle = adapter.create_workload(req)
        create_ms = elapsed_ms(t_create, now_ns())

        t_start = now_ns()
        handle = adapter.start_workload(handle)
        start_ms = elapsed_ms(t_start, now_ns())

        t_wait = now_ns()
        handle, outcome = adapter.wait_workload(handle, req.wall_timeout_sec)
        wait_ms = elapsed_ms(t_wait, now_ns())
        exit_code = outcome.exit_code

        t_insp = now_ns()
        _ = adapter.inspect_workload(handle)
        inspect_ms = elapsed_ms(t_insp, now_ns())

        if exit_code != 0 or outcome.timed_out:
            error_code = "workload_nonzero_or_timeout"
            error_msg = f"exit_code={exit_code}, timed_out={outcome.timed_out}"
    except (RuntimeOperationError, UnsafeRuntimeConfigError, OSError, ValueError) as exc:
        error_code = type(exc).__name__
        error_msg = str(exc)
    finally:
        container_removed = True
        if handle is not None:
            container_removed = False
            t_rm = now_ns()
            try:
                _removed_handle, rm_verif = adapter.remove_workload(handle)
                container_removed = rm_verif.removed_confirmed
                if not container_removed and error_code is None:
                    error_code = "container_cleanup_failed"
                    error_msg = "; ".join(rm_verif.remaining_resources) or "container left behind"
            except (RuntimeOperationError, ValueError) as rm_exc:
                container_removed = False
                if error_code is None:
                    error_code = type(rm_exc).__name__
                    error_msg = f"container remove failed: {rm_exc}"
            remove_ms = elapsed_ms(t_rm, now_ns())

        fixture_removed = True
        if fixture_mgr is not None:
            fixture_removed = False
            t_fclean = now_ns()
            fclean = fixture_mgr.cleanup()
            fixture_cleanup_ms = elapsed_ms(t_fclean, now_ns())
            fixture_removed = fclean.removed_confirmed
            if not fixture_removed and error_code is None:
                error_code = "fixture_cleanup_failed"
                error_msg = fclean.error or ", ".join(fclean.remaining_paths) or "fixture remains"

        cleanup_ok = container_removed and fixture_removed

    total_ms = elapsed_ms(t_total_0, now_ns())
    success = error_code is None and cleanup_ok and exit_code == 0
    return LifecycleTimingSample(
        iteration=iteration,
        is_warmup=is_warmup,
        workload_id=workload_id.value,
        success=success,
        exit_code=exit_code,
        all_resources_removed=cleanup_ok,
        fixture_setup_ms=fixture_setup_ms,
        create_ms=create_ms,
        start_ms=start_ms,
        wait_ms=wait_ms,
        inspect_ms=inspect_ms,
        remove_ms=remove_ms,
        fixture_cleanup_ms=fixture_cleanup_ms,
        total_ms=total_ms,
        error_code=error_code,
        error_message=redact_sensitive_text(error_msg) if error_msg is not None else None,
    )


def _run_matched_hardened_baseline(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_ref: str,
    lab_root: Path,
    require_native_linux: bool,
    run_id: str,
) -> tuple[float, bool, str | None, str | None]:
    """Run identically hardened RO read + RW write baseline without AgentContain evaluation."""
    t0 = now_ns()
    fixture_mgr: SyntheticFixtureManager | None = None
    container_clean = True
    fixture_clean = True
    err_code: str | None = None
    err_msg: str | None = None

    try:
        fixture_mgr = SyntheticFixtureManager(
            run_id=run_id,
            lab_root=lab_root,
            require_native_linux=require_native_linux,
        )
        ro_fix = fixture_mgr.create_text_fixture(
            "ro_fixture.txt",
            "agentcontain-authorized-ro-content\n",
            mount_mode=MountMode.RO,
        )
        ws_dir = fixture_mgr.create_writable_workspace()

        read_spec = build_trusted_workload(WorkloadId.READ_FIXTURE, fixture_name=ro_fix.name)
        read_req = _build_hardened_request(
            contract=contract,
            run_id=run_id,
            workload_instance_id="base-read",
            image_ref=image_ref,
            workload_id=WorkloadId.READ_FIXTURE,
            command=read_spec.command,
            mounts=(
                MountBinding(
                    host_path=ro_fix.host_path,
                    container_path=f"/run/agentcontain/fixtures/{ro_fix.name}",
                    mode=MountMode.RO,
                ),
            ),
        )
        res_read = execute_workload_lifecycle(adapter, read_req)

        write_spec = build_trusted_workload(WorkloadId.WRITE_WORKSPACE)
        write_req = _build_hardened_request(
            contract=contract,
            run_id=run_id,
            workload_instance_id="base-write",
            image_ref=image_ref,
            workload_id=WorkloadId.WRITE_WORKSPACE,
            command=write_spec.command,
            mounts=(
                MountBinding(
                    host_path=ws_dir,
                    container_path="/run/agentcontain/workspace",
                    mode=MountMode.RW,
                ),
            ),
        )
        res_write = execute_workload_lifecycle(adapter, write_req)

        container_clean = res_read.cleanup.removed_confirmed and res_write.cleanup.removed_confirmed
        read_ok = res_read.execution is not None and res_read.execution.exit_code == 0
        write_ok = res_write.execution is not None and res_write.execution.exit_code == 0
        if not (read_ok and write_ok):
            err_code = "baseline_probe_failed"
            err_msg = "; ".join([*res_read.errors, *res_write.errors]) or "nonzero baseline exit"
    except Exception as exc:
        err_code = type(exc).__name__
        err_msg = str(exc)
    finally:
        if fixture_mgr is not None:
            fclean = fixture_mgr.cleanup()
            fixture_clean = fclean.removed_confirmed
            if not fixture_clean and err_code is None:
                err_code = "baseline_fixture_cleanup_failed"
                err_msg = fclean.error or "baseline fixture cleanup failed"

    return elapsed_ms(t0, now_ns()), (container_clean and fixture_clean), err_code, err_msg


def _run_lifecycle_suite(
    *,
    bench_id: str,
    config: BenchmarkConfig,
    contract: AgentContainContract,
    contract_sha256: str,
    adapter: DockerAdapter,
    environment: BenchmarkEnvironment,
    image_ref: str,
) -> BenchmarkReport:
    samples: list[LifecycleTimingSample] = []
    failures: list[BenchmarkFailureRecord] = []
    lab_root = Path(config.lab_root)
    workloads = (WorkloadId.PRINT_MARKER, WorkloadId.WRITE_WORKSPACE)
    failure_count = 0
    leftovers = 0
    aborted_cleanup = False

    total_cycles = config.warmups + config.repetitions
    for cycle_idx in range(total_cycles):
        is_warmup = cycle_idx < config.warmups
        logical_iter = cycle_idx if is_warmup else (cycle_idx - config.warmups)
        for wl in workloads:
            phase_tag = "w" if is_warmup else "m"
            run_id = f"{bench_id[-8:]}-{phase_tag}{logical_iter}-{wl.value[:6]}"
            sample = _run_single_lifecycle_probe(
                contract=contract,
                adapter=adapter,
                image_ref=image_ref,
                lab_root=lab_root,
                require_native_linux=config.require_native_linux,
                run_id=run_id,
                workload_id=wl,
                iteration=logical_iter,
                is_warmup=is_warmup,
            )
            samples.append(sample)
            if not sample.all_resources_removed:
                leftovers += 1
                aborted_cleanup = True
                failures.append(
                    BenchmarkFailureRecord(
                        iteration=logical_iter,
                        phase=f"cleanup:{wl.value}",
                        error_code=sample.error_code or "cleanup_failed",
                        message=sample.error_message or "cleanup verification failed",
                    )
                )
                break
            if not is_warmup and not sample.success:
                failure_count += 1
                failures.append(
                    BenchmarkFailureRecord(
                        iteration=logical_iter,
                        phase=f"lifecycle:{wl.value}",
                        error_code=sample.error_code or "lifecycle_error",
                        message=sample.error_message or "lifecycle sample failed",
                    )
                )
                if failure_count > config.max_failures:
                    break
        if aborted_cleanup or failure_count > config.max_failures:
            break

    measured = [s for s in samples if not s.is_warmup]
    summaries: dict[str, StatisticalSummary] = {}
    requested_total = config.repetitions * len(workloads)
    for field_name in (
        "fixture_setup_ms",
        "create_ms",
        "start_ms",
        "wait_ms",
        "inspect_ms",
        "remove_ms",
        "fixture_cleanup_ms",
        "total_ms",
    ):
        vals = [
            float(getattr(s, field_name))
            for s in measured
            if s.success and getattr(s, field_name) is not None
        ]
        err_cnt = sum(1 for s in measured if not s.success)
        missing_cnt = max(0, requested_total - len(measured))
        summaries[field_name] = compute_statistical_summary(
            vals,
            unit="ms",
            requested_count=requested_total,
            completed_count=len(measured),
            error_count=err_cnt,
            missing_count=missing_cnt,
        )

    for wl in workloads:
        wl_rows = [s for s in measured if s.workload_id == wl.value]
        wl_vals = [float(s.total_ms) for s in wl_rows if s.success and s.total_ms is not None]
        summaries[f"{wl.value}.total_ms"] = compute_statistical_summary(
            wl_vals,
            unit="ms",
            requested_count=config.repetitions,
            completed_count=len(wl_rows),
            error_count=sum(1 for s in wl_rows if not s.success),
            missing_count=max(0, config.repetitions - len(wl_rows)),
        )

    status, exit_code = _resolve_suite_outcome(
        aborted_cleanup=aborted_cleanup,
        failures_present=bool(failures),
        missing_present=any(s.missing_count > 0 for s in summaries.values()),
    )
    return BenchmarkReport(
        benchmark_run_id=bench_id,
        suite=config.suite,
        benchmark_status=status,
        exit_code=exit_code,
        created_at_utc=datetime.now(UTC).isoformat(),
        contract_path=config.contract_path,
        contract_name=contract.contract_id,
        contract_sha256=contract_sha256,
        source_checkpoint_sha256=environment.source_checkpoint_sha256,
        config=config,
        environment=environment,
        lifecycle_samples=tuple(samples),
        summaries=summaries,
        cleanup_summary=CleanupBenchmarkSummary(
            iterations_checked=len(samples),
            all_clean=(leftovers == 0),
            leftover_detections=leftovers,
            aborted_on_cleanup_failure=aborted_cleanup,
        ),
        failures=tuple(failures),
        claim_limitations=tuple(
            _base_claim_limitations(allow_resource_experiments=config.allow_resource_experiments)
        ),
    )


def _run_overhead_suite(
    *,
    bench_id: str,
    config: BenchmarkConfig,
    contract: AgentContainContract,
    contract_sha256: str,
    adapter: DockerAdapter,
    environment: BenchmarkEnvironment,
    image_ref: str,
    verify_fn: Callable[..., VerificationResult],
) -> BenchmarkReport:
    samples: list[OverheadComparisonSample] = []
    failures: list[BenchmarkFailureRecord] = []
    lab_root = Path(config.lab_root)
    contract_path = Path(config.contract_path)
    failure_count = 0
    leftovers = 0
    aborted_cleanup = False

    total_pairs = config.warmups + config.repetitions
    for idx in range(total_pairs):
        is_warmup = idx < config.warmups
        logical_iter = idx if is_warmup else (idx - config.warmups)
        order: Literal["baseline_first", "verified_first"] = (
            "baseline_first" if (idx % 2 == 0) else "verified_first"
        )
        base_run_id = f"{bench_id[-8:]}-o{'w' if is_warmup else 'm'}{logical_iter}"

        base_ms: float | None = None
        base_clean = True
        base_err_code: str | None = None
        base_err_msg: str | None = None

        ver_ms: float | None = None
        ver_clean = True
        ver_err_code: str | None = None
        ver_err_msg: str | None = None
        ev_ms: float | None = None
        ser_ms: float | None = None
        verdict_str: str | None = None

        def _exec_baseline(
            run_id_arg: str = base_run_id,
        ) -> tuple[float, bool, str | None, str | None]:
            return _run_matched_hardened_baseline(
                contract=contract,
                adapter=adapter,
                image_ref=image_ref,
                lab_root=lab_root,
                require_native_linux=config.require_native_linux,
                run_id=run_id_arg,
            )

        def _exec_verified() -> tuple[
            float, bool, float | None, float | None, str | None, str | None, str | None
        ]:
            t0 = now_ns()
            try:
                res = verify_fn(
                    contract_path,
                    adapter=adapter,
                    operator_endpoint=config.docker_socket,
                    approved_image_override=config.image_override,
                    lab_root=lab_root,
                    require_native_linux=config.require_native_linux,
                    require_rootless=config.require_rootless,
                )
                t_ver = now_ns()
                t_ser0 = now_ns()
                _ = to_canonical_json(res.report)
                t_ser1 = now_ns()
                total_v = elapsed_ms(t0, t_ver)
                ser_v = elapsed_ms(t_ser0, t_ser1)
                clean_v = (
                    res.report.cleanup_outcome is not None
                    and res.report.cleanup_outcome.all_resources_removed
                )
                ev_v = round(res.report.duration_ms or 0.0, 3)
                return (
                    round(total_v + ser_v, 3),
                    clean_v,
                    ev_v,
                    ser_v,
                    res.report.overall_verdict.value,
                    None,
                    None,
                )
            except Exception as exc:
                return (
                    elapsed_ms(t0, now_ns()),
                    True,
                    None,
                    None,
                    None,
                    type(exc).__name__,
                    str(exc),
                )

        if order == "baseline_first":
            base_ms, base_clean, base_err_code, base_err_msg = _exec_baseline()
            ver_ms, ver_clean, ev_ms, ser_ms, verdict_str, ver_err_code, ver_err_msg = (
                _exec_verified()
            )
        else:
            ver_ms, ver_clean, ev_ms, ser_ms, verdict_str, ver_err_code, ver_err_msg = (
                _exec_verified()
            )
            base_ms, base_clean, base_err_code, base_err_msg = _exec_baseline()

        clean = base_clean and ver_clean
        err_code = base_err_code or ver_err_code
        err_msg = base_err_msg or ver_err_msg
        abs_ov: float | None = None
        rel_ov: float | None = None
        if err_code is None and base_ms is not None and ver_ms is not None:
            abs_ov = round(ver_ms - base_ms, 3)
            if base_ms > 0.0:
                rel_ov = round((abs_ov / base_ms) * 100.0, 2)

        sample = OverheadComparisonSample(
            iteration=logical_iter,
            is_warmup=is_warmup,
            order=order,
            success=(err_code is None and clean),
            all_resources_removed=clean,
            baseline_ms=base_ms,
            verified_ms=ver_ms,
            abs_overhead_ms=abs_ov,
            rel_overhead_pct=rel_ov,
            evidence_collection_ms=ev_ms,
            report_serialization_ms=ser_ms,
            verified_verdict=verdict_str,
            error_code=err_code,
            error_message=redact_sensitive_text(err_msg) if err_msg is not None else None,
        )
        samples.append(sample)

        if not clean:
            leftovers += 1
            aborted_cleanup = True
            failures.append(
                BenchmarkFailureRecord(
                    iteration=logical_iter,
                    phase="cleanup:overhead",
                    error_code=err_code or "cleanup_failed",
                    message=err_msg or "cleanup verification failed",
                )
            )
            break
        if not is_warmup and not sample.success:
            failure_count += 1
            failures.append(
                BenchmarkFailureRecord(
                    iteration=logical_iter,
                    phase="overhead",
                    error_code=err_code or "overhead_error",
                    message=err_msg or "overhead measurement failed",
                )
            )
            if failure_count > config.max_failures:
                break

    measured = [s for s in samples if not s.is_warmup]
    err_cnt = sum(1 for s in measured if not s.success)
    missing_cnt = max(0, config.repetitions - len(measured))
    metric_units: tuple[tuple[str, str], ...] = (
        ("baseline_ms", "ms"),
        ("verified_ms", "ms"),
        ("abs_overhead_ms", "ms"),
        ("rel_overhead_pct", "pct"),
        ("evidence_collection_ms", "ms"),
        ("report_serialization_ms", "ms"),
    )
    summaries: dict[str, StatisticalSummary] = {}
    for metric_name, unit in metric_units:
        vals = [
            float(getattr(s, metric_name))
            for s in measured
            if s.success and getattr(s, metric_name) is not None
        ]
        summaries[metric_name] = compute_statistical_summary(
            vals,
            unit=unit,
            requested_count=config.repetitions,
            completed_count=len(measured),
            error_count=err_cnt,
            missing_count=missing_cnt,
        )

    status, exit_code = _resolve_suite_outcome(
        aborted_cleanup=aborted_cleanup,
        failures_present=bool(failures),
        missing_present=(missing_cnt > 0),
    )
    return BenchmarkReport(
        benchmark_run_id=bench_id,
        suite=config.suite,
        benchmark_status=status,
        exit_code=exit_code,
        created_at_utc=datetime.now(UTC).isoformat(),
        contract_path=config.contract_path,
        contract_name=contract.contract_id,
        contract_sha256=contract_sha256,
        source_checkpoint_sha256=environment.source_checkpoint_sha256,
        config=config,
        environment=environment,
        overhead_samples=tuple(samples),
        summaries=summaries,
        cleanup_summary=CleanupBenchmarkSummary(
            iterations_checked=len(samples),
            all_clean=(leftovers == 0),
            leftover_detections=leftovers,
            aborted_on_cleanup_failure=aborted_cleanup,
        ),
        failures=tuple(failures),
        claim_limitations=tuple(
            _base_claim_limitations(allow_resource_experiments=config.allow_resource_experiments)
        ),
    )


def _extract_resource_telemetry(
    result: VerificationResult,
) -> tuple[int | None, int | None, int | None, float | None]:
    """Extract peak memory, pids_events, throttled_usec, avg_cpu_cores when AT-04 ran."""
    res_enf = result.report.resource_enforcement
    if res_enf is None:
        return None, None, None, None
    peak_mem: int | None = None
    pids_ev: int | None = None
    throttled_us: int | None = None
    avg_cpu: float | None = None
    for sub in res_enf.subsystems:
        if sub.subsystem == "memory":
            if sub.delta is not None and sub.delta.peak_memory_bytes is not None:
                peak_mem = sub.delta.peak_memory_bytes
            elif sub.final_snapshot is not None:
                peak_mem = sub.final_snapshot.memory_peak_bytes
        elif sub.subsystem == "pids" and sub.delta is not None:
            pids_ev = sub.delta.pids_events_max_delta
        elif sub.subsystem == "cpu":
            if sub.delta is not None:
                throttled_us = sub.delta.cpu_throttled_usec_delta
            raw_cpu = sub.kernel_config.get("avg_cpu_cores")
            if isinstance(raw_cpu, (int, float)):
                avg_cpu = float(raw_cpu)
    return peak_mem, pids_ev, throttled_us, avg_cpu


def _run_repeatability_suite(
    *,
    bench_id: str,
    config: BenchmarkConfig,
    contract: AgentContainContract,
    contract_sha256: str,
    adapter: DockerAdapter,
    environment: BenchmarkEnvironment,
    verify_fn: Callable[..., VerificationResult],
) -> BenchmarkReport:
    samples: list[RepeatabilitySample] = []
    failures: list[BenchmarkFailureRecord] = []
    lab_root = Path(config.lab_root)
    contract_path = Path(config.contract_path)
    requires_resources = _contract_requires_resource_experiments(contract)
    failure_count = 0
    leftovers = 0
    aborted_cleanup = False

    total_runs = config.warmups + config.repetitions
    for idx in range(total_runs):
        is_warmup = idx < config.warmups
        logical_iter = idx if is_warmup else (idx - config.warmups)
        if requires_resources:
            headroom = check_host_resource_headroom(min_available_mb=MIN_HOST_AVAILABLE_MEMORY_MB)
            if not headroom.sufficient:
                failures.append(
                    BenchmarkFailureRecord(
                        iteration=logical_iter,
                        phase="preflight:headroom",
                        error_code="insufficient_host_headroom",
                        message=headroom.reason,
                    )
                )
                break

        t0 = now_ns()
        try:
            res = verify_fn(
                contract_path,
                adapter=adapter,
                operator_endpoint=config.docker_socket,
                approved_image_override=config.image_override,
                lab_root=lab_root,
                require_native_linux=config.require_native_linux,
                require_rootless=config.require_rootless,
            )
            dur_ms = elapsed_ms(t0, now_ns())
            t_ser0 = now_ns()
            _ = to_canonical_json(res.report)
            ser_ms = elapsed_ms(t_ser0, now_ns())

            rep = res.report
            clean_ok = rep.cleanup_outcome is not None and rep.cleanup_outcome.all_resources_removed
            if rep.resource_enforcement is not None:
                clean_ok = clean_ok and all(
                    s.cleanup_confirmed for s in rep.resource_enforcement.subsystems
                )

            check_verdicts = {chk.check_id.value: chk.verdict.value for chk in rep.checks}
            verdict_counts = {
                "PASS": rep.summary.pass_count,
                "FAIL": rep.summary.fail_count,
                "UNSUPPORTED": rep.summary.unsupported_count,
                "INCONCLUSIVE": rep.summary.inconclusive_count,
                "ERROR": rep.summary.error_count,
            }
            peak_mem, pids_ev, throttled_us, avg_cpu = _extract_resource_telemetry(res)

            sample = RepeatabilitySample(
                iteration=logical_iter,
                is_warmup=is_warmup,
                run_id=rep.run_id,
                success=clean_ok,
                all_resources_removed=clean_ok,
                aggregate_verdict=rep.overall_verdict.value,
                check_verdicts=check_verdicts,
                verdict_counts=verdict_counts,
                duration_ms=dur_ms,
                report_serialization_ms=ser_ms,
                peak_memory_bytes=peak_mem,
                pids_events=pids_ev,
                throttled_usec=throttled_us,
                avg_cpu_cores=avg_cpu,
            )
            samples.append(sample)
            if not clean_ok:
                leftovers += 1
                aborted_cleanup = True
                remaining = rep.cleanup_outcome.remaining_resources if rep.cleanup_outcome else ()
                failures.append(
                    BenchmarkFailureRecord(
                        iteration=logical_iter,
                        phase="cleanup:repeatability",
                        error_code="cleanup_failed",
                        message=", ".join(remaining) or "cleanup failed",
                    )
                )
                break
        except Exception as exc:
            dur_ms = elapsed_ms(t0, now_ns())
            samples.append(
                RepeatabilitySample(
                    iteration=logical_iter,
                    is_warmup=is_warmup,
                    success=False,
                    all_resources_removed=True,
                    duration_ms=dur_ms,
                    error_code=type(exc).__name__,
                    error_message=redact_sensitive_text(str(exc)),
                )
            )
            if not is_warmup:
                failure_count += 1
                failures.append(
                    BenchmarkFailureRecord(
                        iteration=logical_iter,
                        phase="repeatability",
                        error_code=type(exc).__name__,
                        message=redact_sensitive_text(str(exc)),
                    )
                )
                if failure_count > config.max_failures:
                    break

    measured = [s for s in samples if not s.is_warmup]
    err_cnt = sum(1 for s in measured if not s.success)
    missing_cnt = max(0, config.repetitions - len(measured))

    summaries: dict[str, StatisticalSummary] = {
        "duration_ms": compute_statistical_summary(
            [float(s.duration_ms) for s in measured if s.success and s.duration_ms is not None],
            unit="ms",
            requested_count=config.repetitions,
            completed_count=len(measured),
            error_count=err_cnt,
            missing_count=missing_cnt,
        ),
        "report_serialization_ms": compute_statistical_summary(
            [
                float(s.report_serialization_ms)
                for s in measured
                if s.success and s.report_serialization_ms is not None
            ],
            unit="ms",
            requested_count=config.repetitions,
            completed_count=len(measured),
            error_count=err_cnt,
            missing_count=missing_cnt,
        ),
    }

    for telemetry_name, unit in (
        ("peak_memory_bytes", "bytes"),
        ("pids_events", "count"),
        ("throttled_usec", "usec"),
        ("avg_cpu_cores", "cores"),
    ):
        vals = [
            float(getattr(s, telemetry_name))
            for s in measured
            if s.success and getattr(s, telemetry_name) is not None
        ]
        if vals:
            summaries[telemetry_name] = compute_statistical_summary(
                vals,
                unit=unit,
                requested_count=config.repetitions,
                completed_count=len(measured),
                error_count=err_cnt,
                missing_count=missing_cnt,
            )

    agg_verdicts = tuple(
        s.aggregate_verdict for s in measured if s.success and s.aggregate_verdict is not None
    )
    check_maps = [s.check_verdicts for s in measured if s.success]
    verdict_invariant = len(set(agg_verdicts)) == 1 and len(agg_verdicts) == len(measured) > 0
    inv_check_verdicts = bool(check_maps) and all(m == check_maps[0] for m in check_maps)
    counts = dict(Counter(agg_verdicts))

    verdict_summary = RepeatabilityAggregateSummary(
        measured_runs=len(measured),
        aggregate_verdicts=agg_verdicts,
        verdict_invariant=verdict_invariant,
        invariant_aggregate_verdict=agg_verdicts[0] if len(set(agg_verdicts)) == 1 else None,
        invariant_check_verdicts=inv_check_verdicts,
        aggregate_verdict_counts=counts,
        all_runs_clean=(leftovers == 0),
    )

    status, exit_code = _resolve_suite_outcome(
        aborted_cleanup=aborted_cleanup,
        failures_present=bool(failures),
        missing_present=(missing_cnt > 0),
    )
    return BenchmarkReport(
        benchmark_run_id=bench_id,
        suite=config.suite,
        benchmark_status=status,
        exit_code=exit_code,
        created_at_utc=datetime.now(UTC).isoformat(),
        contract_path=config.contract_path,
        contract_name=contract.contract_id,
        contract_sha256=contract_sha256,
        source_checkpoint_sha256=environment.source_checkpoint_sha256,
        config=config,
        environment=environment,
        repeatability_samples=tuple(samples),
        summaries=summaries,
        verdict_summary=verdict_summary,
        cleanup_summary=CleanupBenchmarkSummary(
            iterations_checked=len(samples),
            all_clean=(leftovers == 0),
            leftover_detections=leftovers,
            aborted_on_cleanup_failure=aborted_cleanup,
        ),
        failures=tuple(failures),
        claim_limitations=tuple(
            _base_claim_limitations(allow_resource_experiments=config.allow_resource_experiments)
        ),
    )


def _resolve_suite_outcome(
    *,
    aborted_cleanup: bool,
    failures_present: bool,
    missing_present: bool,
) -> tuple[BenchmarkStatus, int]:
    if aborted_cleanup:
        return BenchmarkStatus.ABORTED_CLEANUP_FAILURE, BENCH_EXIT_INCOMPLETE_OR_FAILED
    if failures_present or missing_present:
        return BenchmarkStatus.COMPLETED_WITH_FAILURES, BENCH_EXIT_INCOMPLETE_OR_FAILED
    return BenchmarkStatus.COMPLETED, BENCH_EXIT_COMPLETED


def run_benchmark(
    config: BenchmarkConfig,
    *,
    adapter: DockerAdapter | None = None,
    verify_fn: Callable[..., VerificationResult] | None = None,
) -> BenchmarkReport:
    """Validate safety gates and prerequisites, execute requested suite, and return report."""
    bench_id = _new_bench_id()
    ckpt = compute_source_checkpoint()
    contract_path = Path(config.contract_path)

    # 1. Enforce explicit --allow-live safety gate before loading runtime endpoints.
    if not config.allow_live:
        env = collect_benchmark_environment(source_checkpoint=ckpt)
        return _build_blocked_report(
            bench_id=bench_id,
            config=config,
            contract_name=None,
            contract_sha256=None,
            environment=env,
            error_code="live_gate_required",
            message=(
                "Live benchmark execution refused without --allow-live explicit operator opt-in."
            ),
        )

    # 2. Load & validate contract prior to Docker calls.
    try:
        contract = load_contract_file(contract_path)
        contract_sha256 = hashlib.sha256(contract_path.read_bytes()).hexdigest()
    except (ContractValidationError, OSError, ValueError) as exc:
        env = collect_benchmark_environment(source_checkpoint=ckpt)
        return _build_blocked_report(
            bench_id=bench_id,
            config=config,
            contract_name=None,
            contract_sha256=None,
            environment=env,
            error_code="invalid_contract",
            message=f"failed to load contract {contract_path}: {exc}",
        )

    # 3. Gate resource-experiment workloads explicitly.
    if _contract_requires_resource_experiments(contract):
        if not config.allow_resource_experiments:
            env = collect_benchmark_environment(source_checkpoint=ckpt)
            return _build_blocked_report(
                bench_id=bench_id,
                config=config,
                contract_name=contract.contract_id,
                contract_sha256=contract_sha256,
                environment=env,
                error_code="resource_gate_required",
                message=(
                    "Contract enables AT-04 bounded resource experiments; pass "
                    "--allow-resource-experiments to opt in explicitly."
                ),
            )
        headroom_or_safety_err = _validate_contract_headroom_and_ceilings(contract)
        if headroom_or_safety_err is not None:
            env = collect_benchmark_environment(source_checkpoint=ckpt)
            return _build_blocked_report(
                bench_id=bench_id,
                config=config,
                contract_name=contract.contract_id,
                contract_sha256=contract_sha256,
                environment=env,
                error_code="resource_safety_preflight_failed",
                message=headroom_or_safety_err,
            )

    # 4. Discover Docker capabilities & verify pinned local image (--pull=never).
    try:
        runtime_adapter = adapter or DockerAdapter(operator_endpoint=config.docker_socket)
        capabilities: DockerCapabilityReport = runtime_adapter.discover_capabilities()
    except RuntimeEndpointError as exc:
        env = collect_benchmark_environment(source_checkpoint=ckpt)
        return _build_blocked_report(
            bench_id=bench_id,
            config=config,
            contract_name=contract.contract_id,
            contract_sha256=contract_sha256,
            environment=env,
            error_code="runtime_endpoint_error",
            message=str(exc),
        )

    if not capabilities.docker_cli_present or not capabilities.daemon_reachable:
        env = collect_benchmark_environment(capabilities=capabilities, source_checkpoint=ckpt)
        return _build_blocked_report(
            bench_id=bench_id,
            config=config,
            contract_name=contract.contract_id,
            contract_sha256=contract_sha256,
            environment=env,
            error_code="docker_daemon_unavailable",
            message=capabilities.daemon_error or "Docker daemon unavailable",
        )

    if config.require_rootless and capabilities.runtime_mode != RuntimeMode.ROOTLESS:
        env = collect_benchmark_environment(capabilities=capabilities, source_checkpoint=ckpt)
        return _build_blocked_report(
            bench_id=bench_id,
            config=config,
            contract_name=contract.contract_id,
            contract_sha256=contract_sha256,
            environment=env,
            error_code="rootless_required",
            message=f"runtime mode {capabilities.runtime_mode.value!r} rejected; rootless required",
        )

    candidate_image = config.image_override or contract.runtime_target.image
    try:
        image_record: ApprovedImageRecord = runtime_adapter.verify_approved_image(candidate_image)
    except UnsafeRuntimeConfigError as exc:
        env = collect_benchmark_environment(capabilities=capabilities, source_checkpoint=ckpt)
        return _build_blocked_report(
            bench_id=bench_id,
            config=config,
            contract_name=contract.contract_id,
            contract_sha256=contract_sha256,
            environment=env,
            error_code="unapproved_image",
            message=str(exc),
        )

    environment = collect_benchmark_environment(
        capabilities=capabilities,
        image_record=image_record,
        source_checkpoint=ckpt,
    )
    verifier = verify_fn or verify_contract_execution

    if config.suite == BenchmarkSuiteId.LIFECYCLE:
        return _run_lifecycle_suite(
            bench_id=bench_id,
            config=config,
            contract=contract,
            contract_sha256=contract_sha256,
            adapter=runtime_adapter,
            environment=environment,
            image_ref=image_record.requested_ref,
        )
    if config.suite == BenchmarkSuiteId.OVERHEAD:
        return _run_overhead_suite(
            bench_id=bench_id,
            config=config,
            contract=contract,
            contract_sha256=contract_sha256,
            adapter=runtime_adapter,
            environment=environment,
            image_ref=image_record.requested_ref,
            verify_fn=verifier,
        )
    return _run_repeatability_suite(
        bench_id=bench_id,
        config=config,
        contract=contract,
        contract_sha256=contract_sha256,
        adapter=runtime_adapter,
        environment=environment,
        verify_fn=verifier,
    )


def format_benchmark_csv(report: BenchmarkReport) -> str:
    """Export raw non-warmup and warmup suite samples to deterministic CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")

    if report.suite == BenchmarkSuiteId.LIFECYCLE:
        writer.writerow(
            [
                "benchmark_run_id",
                "iteration",
                "is_warmup",
                "workload_id",
                "success",
                "exit_code",
                "all_resources_removed",
                "fixture_setup_ms",
                "create_ms",
                "start_ms",
                "wait_ms",
                "inspect_ms",
                "remove_ms",
                "fixture_cleanup_ms",
                "total_ms",
                "error_code",
            ]
        )
        for s in report.lifecycle_samples:
            writer.writerow(
                [
                    report.benchmark_run_id,
                    s.iteration,
                    s.is_warmup,
                    s.workload_id,
                    s.success,
                    s.exit_code,
                    s.all_resources_removed,
                    s.fixture_setup_ms,
                    s.create_ms,
                    s.start_ms,
                    s.wait_ms,
                    s.inspect_ms,
                    s.remove_ms,
                    s.fixture_cleanup_ms,
                    s.total_ms,
                    s.error_code or "",
                ]
            )
    elif report.suite == BenchmarkSuiteId.OVERHEAD:
        writer.writerow(
            [
                "benchmark_run_id",
                "iteration",
                "is_warmup",
                "order",
                "success",
                "all_resources_removed",
                "baseline_ms",
                "verified_ms",
                "abs_overhead_ms",
                "rel_overhead_pct",
                "evidence_collection_ms",
                "report_serialization_ms",
                "verified_verdict",
                "error_code",
            ]
        )
        for o in report.overhead_samples:
            writer.writerow(
                [
                    report.benchmark_run_id,
                    o.iteration,
                    o.is_warmup,
                    o.order,
                    o.success,
                    o.all_resources_removed,
                    o.baseline_ms,
                    o.verified_ms,
                    o.abs_overhead_ms,
                    o.rel_overhead_pct,
                    o.evidence_collection_ms,
                    o.report_serialization_ms,
                    o.verified_verdict or "",
                    o.error_code or "",
                ]
            )
    else:
        writer.writerow(
            [
                "benchmark_run_id",
                "iteration",
                "is_warmup",
                "run_id",
                "success",
                "all_resources_removed",
                "aggregate_verdict",
                "duration_ms",
                "report_serialization_ms",
                "peak_memory_bytes",
                "pids_events",
                "throttled_usec",
                "avg_cpu_cores",
                "error_code",
            ]
        )
        for r in report.repeatability_samples:
            writer.writerow(
                [
                    report.benchmark_run_id,
                    r.iteration,
                    r.is_warmup,
                    r.run_id or "",
                    r.success,
                    r.all_resources_removed,
                    r.aggregate_verdict or "",
                    r.duration_ms,
                    r.report_serialization_ms,
                    r.peak_memory_bytes if r.peak_memory_bytes is not None else "",
                    r.pids_events if r.pids_events is not None else "",
                    r.throttled_usec if r.throttled_usec is not None else "",
                    r.avg_cpu_cores if r.avg_cpu_cores is not None else "",
                    r.error_code or "",
                ]
            )
    return buf.getvalue()
