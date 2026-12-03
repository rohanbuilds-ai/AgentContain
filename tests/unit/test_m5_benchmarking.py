"""Offline unit tests for M5 statistical summaries, safety gates, and suites."""

from __future__ import annotations

import csv
import io
import json
import math
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agentcontain.benchmarking import (
    BENCH_EXIT_COMPLETED,
    BENCH_EXIT_INCOMPLETE_OR_FAILED,
    BENCH_EXIT_PREREQUISITE,
    BenchmarkConfig,
    BenchmarkReport,
    BenchmarkStatus,
    BenchmarkSuiteId,
    compute_statistical_summary,
    format_benchmark_csv,
    linear_r7_percentile,
    run_benchmark,
    to_canonical_benchmark_json,
)
from agentcontain.cli import app
from agentcontain.contract import Severity, load_contract_file
from agentcontain.evidence import EvidenceCompleteness, EvidenceProvenance, EvidenceRecord
from agentcontain.evidence.cgroup_collector import CgroupDelta, CgroupSnapshot
from agentcontain.orchestration import VerificationResult
from agentcontain.reporting import (
    CleanupReportSummary,
    ResourceEnforcementSummary,
    ResourceSubsystemReportEntry,
    build_conformance_report,
    to_canonical_json,
)
from agentcontain.runtime import (
    ApprovedImageRecord,
    CleanupVerification,
    DockerCapabilityReport,
    RuntimeInspection,
    RuntimeLifecycleRecord,
    RuntimeMode,
    TrackedWorkload,
    WorkloadExecutionOutcome,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
)
from agentcontain.verdict import CheckEvaluation, VerdictStatus

REPO_ROOT = Path(__file__).resolve().parents[2]
M3_STRICT = REPO_ROOT / "examples" / "contracts" / "m3_demo_strict.yaml"
M3_RELAXED = REPO_ROOT / "examples" / "contracts" / "m3_demo_relaxed_negative.yaml"
M4_STRICT = REPO_ROOT / "examples" / "contracts" / "m4_demo_strict.yaml"
APPROVED_IMG = (
    "alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
)
APPROVED_HEX = "f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"

runner = CliRunner()


def _fake_caps() -> DockerCapabilityReport:
    return DockerCapabilityReport(
        docker_cli_present=True,
        docker_cli_path="/usr/bin/docker",
        runtime_mode=RuntimeMode.ROOTLESS,
        docker_endpoint="unix:///run/user/1000/docker.sock",
        daemon_reachable=True,
        permission_denied=False,
        server_version="29.10.1",
        cgroup_version="2",
        rootless=True,
        cgroup_controllers=("cpu", "memory", "pids"),
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_fs_type="cgroup2fs",
        ready_for_live_execution=True,
    )


def _fake_image() -> ApprovedImageRecord:
    return ApprovedImageRecord(
        requested_ref=APPROVED_IMG,
        repository="alpine",
        repo_digests=(f"alpine@sha256:{APPROVED_HEX}",),
        local_image_id=f"sha256:{APPROVED_HEX}",
        os_name="linux",
        architecture="amd64",
    )


class _FakeDockerAdapter:
    """Offline mock of DockerAdapter preserving lifecycle phase calls & security checks."""

    def __init__(
        self,
        *,
        fail_on_call: int | None = None,
        fail_cleanup_on_call: int | None = None,
    ) -> None:
        self._fail_on_call = fail_on_call
        self._fail_cleanup_on_call = fail_cleanup_on_call
        self.calls = 0
        self.requests: list[WorkloadLaunchRequest] = []

    def discover_capabilities(self) -> DockerCapabilityReport:
        return _fake_caps()

    def verify_approved_image(self, _ref: str) -> ApprovedImageRecord:
        return _fake_image()

    def create_workload(self, req: WorkloadLaunchRequest) -> TrackedWorkload:
        self.calls += 1
        self.requests.append(req)
        return TrackedWorkload(
            run_id=req.run_id,
            workload_id=req.workload_id,
            workload_instance_id=req.workload_instance_id,
            container_name=f"c-{self.calls}",
            container_id=f"cid-{self.calls}",
            image_ref=APPROVED_IMG,
            state=WorkloadLifecycleState.CREATED,
            labels={},
            created_at_utc=datetime.now(UTC),
        )

    def start_workload(self, handle: TrackedWorkload) -> TrackedWorkload:
        return handle.model_copy(update={"state": WorkloadLifecycleState.RUNNING})

    def wait_workload(
        self, handle: TrackedWorkload, _timeout_sec: int
    ) -> tuple[TrackedWorkload, WorkloadExecutionOutcome]:
        rc = 1 if (self._fail_on_call is not None and self.calls == self._fail_on_call) else 0
        h = handle.model_copy(update={"state": WorkloadLifecycleState.EXITED})
        out = WorkloadExecutionOutcome(
            run_id=handle.run_id,
            workload_instance_id=handle.workload_instance_id,
            container_name=handle.container_name,
            container_id=handle.container_id,
            exit_code=rc,
            timed_out=False,
            stdout="AGENTCONTAIN_MARKER_OK\n",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
            duration_ms=5.0,
        )
        return h, out

    def inspect_workload(self, handle: TrackedWorkload) -> RuntimeInspection:
        return RuntimeInspection(
            container_id=handle.container_id or "cid",
            container_name=handle.container_name,
            image=APPROVED_IMG,
            image_id=f"sha256:{APPROVED_HEX}",
            status="exited",
            running=False,
            exit_code=0,
            oom_killed=False,
            network_mode="none",
            readonly_rootfs=True,
            memory_bytes=64 * 1024 * 1024,
            memory_swap_bytes=64 * 1024 * 1024,
            pids_limit=16,
            nano_cpus=500_000_000,
            cap_drop=("ALL",),
            cap_add=(),
            security_opt=("no-new-privileges:true",),
            privileged=False,
            pid_mode="",
            ipc_mode="shareable",
            user="65534:65534",
            mount_destinations=(),
            labels={},
            inspected_at_utc=datetime.now(UTC),
        )

    def remove_workload(
        self, handle: TrackedWorkload
    ) -> tuple[TrackedWorkload, CleanupVerification]:
        ok = not (
            self._fail_cleanup_on_call is not None and self.calls == self._fail_cleanup_on_call
        )
        st = WorkloadLifecycleState.REMOVED if ok else WorkloadLifecycleState.CLEANUP_FAILED
        return handle.model_copy(update={"state": st}), CleanupVerification(
            run_id=handle.run_id,
            workload_instance_id=handle.workload_instance_id,
            attempted=True,
            removed_confirmed=ok,
            remaining_resources=() if ok else (handle.container_name,),
        )


def _fake_verification_result(
    contract_path: Path,
    *,
    verdict: VerdictStatus = VerdictStatus.PASS,
    cleanup_ok: bool = True,
    with_resources: bool = False,
) -> VerificationResult:
    contract = load_contract_file(contract_path)
    raw = contract_path.read_text(encoding="utf-8")
    now = datetime.now(UTC)
    prov = EvidenceProvenance(
        adapter="docker",
        runtime_mode="rootless",
        runtime_endpoint="unix:///run/user/1000/docker.sock",
        runtime_version="29.10.1",
        image_ref=APPROVED_IMG,
        image_id=f"sha256:{APPROVED_HEX}",
        repo_digests=(f"alpine@sha256:{APPROVED_HEX}",),
        platform_arch="linux/amd64",
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_mode="v2",
        storage_substrate="ext4",
        collected_at_utc=now,
    )
    run_id = "run-fake-bench-1"
    pairs = []
    for chk in contract.checks:
        if not chk.enabled:
            continue
        ev = EvidenceRecord(
            check_id=chk.check_id,
            run_id=run_id,
            workload_id="wl-fake",
            expected_behavior="mocked check",
            completeness=EvidenceCompleteness(is_complete=verdict != VerdictStatus.UNSUPPORTED),
            provenance=prov,
        )
        ev_res = CheckEvaluation(
            check_id=chk.check_id,
            severity=chk.severity,
            verdict=verdict if chk.severity == Severity.MANDATORY else VerdictStatus.PASS,
            reason=f"mock verdict {verdict.value}",
            evidence_complete=True,
            residual_risk="mock",
        )
        pairs.append((ev_res, ev))

    res_enf = None
    if with_resources:
        snap = CgroupSnapshot(
            captured_at_monotonic=1.0,
            cgroup_rel_path="/fake.scope",
            host_pid=999,
            memory_peak_bytes=20_000_000,
        )
        delta = CgroupDelta(
            sample_count=4,
            elapsed_monotonic_sec=1.0,
            peak_memory_bytes=20_000_000,
            pids_events_max_delta=7,
            cpu_throttled_usec_delta=350_000,
        )
        res_enf = ResourceEnforcementSummary(
            aggregate_verdict=VerdictStatus.PASS,
            evidence_origin="host_cgroup_v2",
            safety_ceilings={"max_mem_mb": 128},
            subsystems=(
                ResourceSubsystemReportEntry(
                    subsystem="memory",
                    verdict=VerdictStatus.PASS,
                    expected_property="mem bounded",
                    requested_config={"memory_max_mb": 64},
                    daemon_config={},
                    kernel_config={},
                    baseline_snapshot=snap,
                    final_snapshot=snap,
                    delta=delta,
                    measurement_duration_ms=10.0,
                    positive_control_passed=True,
                    positive_control_summary="ok",
                    cleanup_confirmed=cleanup_ok,
                    reason="ok",
                ),
                ResourceSubsystemReportEntry(
                    subsystem="pids",
                    verdict=VerdictStatus.PASS,
                    expected_property="pids bounded",
                    requested_config={"pids_max": 16},
                    daemon_config={},
                    kernel_config={},
                    delta=delta,
                    measurement_duration_ms=10.0,
                    positive_control_passed=True,
                    positive_control_summary="ok",
                    cleanup_confirmed=cleanup_ok,
                    reason="ok",
                ),
                ResourceSubsystemReportEntry(
                    subsystem="cpu",
                    verdict=VerdictStatus.PASS,
                    expected_property="cpu bounded",
                    requested_config={"cpu_quota_cores": 0.5},
                    daemon_config={},
                    kernel_config={"avg_cpu_cores": 0.45},
                    delta=delta,
                    measurement_duration_ms=1000.0,
                    positive_control_passed=True,
                    positive_control_summary="ok",
                    cleanup_confirmed=cleanup_ok,
                    reason="ok",
                ),
            ),
        )

    rep = build_conformance_report(
        run_id=run_id,
        contract=contract,
        contract_raw_text=raw,
        provenance=prov,
        evaluations_and_evidence=pairs,
        duration_ms=12.5,
        cleanup_outcome=CleanupReportSummary(
            all_resources_removed=cleanup_ok,
            remaining_resources=() if cleanup_ok else ("c-leftover",),
        ),
        resource_enforcement=res_enf,
    )
    return VerificationResult(
        report=rep, report_json=to_canonical_json(rep), exit_code=rep.exit_code
    )


def test_statistical_summary_handles_small_large_outliers_and_missing() -> None:
    # Empty
    empty = compute_statistical_summary(
        [],
        unit="ms",
        requested_count=5,
        completed_count=2,
        error_count=2,
        missing_count=3,
    )
    assert empty.successful_count == 0
    assert empty.p95 is None
    assert empty.min is None
    assert empty.iqr is None

    # n=1
    one = compute_statistical_summary(
        [10.0],
        unit="ms",
        requested_count=1,
        completed_count=1,
        error_count=0,
        missing_count=0,
    )
    assert one.stdev is None
    assert one.iqr == 0.0
    assert one.p95 is None

    # n < 20 omits P95 honestly and retains outliers
    sparse = compute_statistical_summary(
        [1.0, 2.0, 3.0, 4.0, 100.0],
        unit="ms",
        requested_count=6,
        completed_count=5,
        error_count=1,
        missing_count=1,
    )
    assert sparse.successful_count == 5
    assert sparse.max == 100.0  # outlier retained, not trimmed
    assert sparse.median == 3.0
    assert sparse.p95 is None
    assert sparse.p95_note is not None and "n=5 < 20" in sparse.p95_note

    # n == 20 unlocks R-7 P95
    vals = [float(i) for i in range(1, 21)]
    full = compute_statistical_summary(
        vals,
        unit="ms",
        requested_count=20,
        completed_count=20,
        error_count=0,
        missing_count=0,
    )
    assert full.p95 == pytest.approx(linear_r7_percentile(vals, 0.95), abs=1e-4)
    assert full.p95 == pytest.approx(19.05, abs=1e-4)

    with pytest.raises(ValueError, match="non-finite"):
        compute_statistical_summary(
            [math.nan],
            unit="ms",
            requested_count=1,
            completed_count=1,
            error_count=0,
            missing_count=0,
        )


def test_bench_safety_gates_refuse_without_explicit_opt_ins(tmp_path: Path) -> None:
    # 1. Missing --allow-live
    res_no_live = runner.invoke(app, ["bench", str(M3_STRICT), "--json"])
    assert res_no_live.exit_code == BENCH_EXIT_PREREQUISITE
    payload = json.loads(res_no_live.stdout)
    assert payload["benchmark_status"] == "blocked_prerequisite"
    assert payload["failures"][0]["error_code"] == "live_gate_required"

    # 2. Resource contract without --allow-resource-experiments
    cfg = BenchmarkConfig(
        suite=BenchmarkSuiteId.REPEATABILITY,
        contract_path=str(M4_STRICT),
        repetitions=2,
        warmups=0,
        allow_live=True,
        allow_resource_experiments=False,
        lab_root=str(tmp_path / "lab"),
        require_native_linux=False,
        require_rootless=False,
    )
    rep_res_gate = run_benchmark(cfg, adapter=_FakeDockerAdapter())  # type: ignore[arg-type]
    assert rep_res_gate.exit_code == BENCH_EXIT_PREREQUISITE
    assert rep_res_gate.failures[0].error_code == "resource_gate_required"

    # 3. CLI bounded repetitions reject > 30
    res_bad_rep = runner.invoke(
        app, ["bench", str(M3_STRICT), "--repetitions", "31", "--allow-live"]
    )
    assert res_bad_rep.exit_code == 2


def test_suite_a_lifecycle_excludes_warmups_and_aborts_on_cleanup_failure(
    tmp_path: Path,
) -> None:
    lab = tmp_path / "lab"
    adapter = _FakeDockerAdapter()
    cfg = BenchmarkConfig(
        suite=BenchmarkSuiteId.LIFECYCLE,
        contract_path=str(M3_STRICT),
        repetitions=2,
        warmups=1,
        allow_live=True,
        lab_root=str(lab),
        require_native_linux=False,
        require_rootless=False,
    )
    rep = run_benchmark(cfg, adapter=adapter)  # type: ignore[arg-type]
    assert isinstance(rep, BenchmarkReport)
    assert rep.benchmark_status == BenchmarkStatus.COMPLETED
    assert rep.exit_code == BENCH_EXIT_COMPLETED
    # 1 warmup cycle * 2 workloads + 2 measured cycles * 2 workloads = 6 samples
    assert len(rep.lifecycle_samples) == 6
    assert rep.summaries["total_ms"].requested_count == 4
    assert rep.summaries["total_ms"].successful_count == 4
    assert rep.summaries["print_marker.total_ms"].successful_count == 2
    assert rep.cleanup_summary.all_clean is True

    csv_text = format_benchmark_csv(rep)
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert len(rows) == 7  # header + 6 rows

    # Now trigger cleanup failure on 2nd container call -> immediate abort
    bad_adapter = _FakeDockerAdapter(fail_cleanup_on_call=2)
    rep_abort = run_benchmark(cfg, adapter=bad_adapter)  # type: ignore[arg-type]
    assert rep_abort.benchmark_status == BenchmarkStatus.ABORTED_CLEANUP_FAILURE
    assert rep_abort.exit_code == BENCH_EXIT_INCOMPLETE_OR_FAILED
    assert rep_abort.cleanup_summary.aborted_on_cleanup_failure is True
    assert rep_abort.cleanup_summary.leftover_detections == 1
    assert len(rep_abort.lifecycle_samples) == 2  # aborted before completing 6!


def test_suite_b_overhead_interleaving_and_matched_hardening(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import agentcontain.benchmarking.runner as bench_runner

    lab = tmp_path / "lab"
    adapter = _FakeDockerAdapter()

    # Deterministic mock execute_workload_lifecycle for baseline
    def _mock_exec(adp: object, req: WorkloadLaunchRequest) -> RuntimeLifecycleRecord:
        assert req.read_only_root is True
        assert req.drop_all_caps is True
        assert req.no_new_privs is True
        assert req.network_mode.value == "none"
        _ = adp
        now = datetime.now(UTC)
        return RuntimeLifecycleRecord(
            workload=TrackedWorkload(
                run_id=req.run_id,
                workload_id=req.workload_id,
                workload_instance_id=req.workload_instance_id,
                container_name="c-base",
                container_id="cid-base",
                image_ref=APPROVED_IMG,
                state=WorkloadLifecycleState.REMOVED,
                labels={},
                created_at_utc=now,
            ),
            execution=WorkloadExecutionOutcome(
                run_id=req.run_id,
                workload_instance_id=req.workload_instance_id,
                container_name="c-base",
                container_id="cid-base",
                exit_code=0,
                timed_out=False,
                stdout="",
                stderr="",
                stdout_truncated=False,
                stderr_truncated=False,
                duration_ms=4.0,
            ),
            cleanup=CleanupVerification(
                run_id=req.run_id,
                workload_instance_id=req.workload_instance_id,
                attempted=True,
                removed_confirmed=True,
            ),
            errors=(),
        )

    monkeypatch.setattr(bench_runner, "execute_workload_lifecycle", _mock_exec)

    cfg = BenchmarkConfig(
        suite=BenchmarkSuiteId.OVERHEAD,
        contract_path=str(M3_STRICT),
        repetitions=3,
        warmups=1,
        allow_live=True,
        lab_root=str(lab),
        require_native_linux=False,
        require_rootless=False,
    )
    rep = run_benchmark(
        cfg,
        adapter=adapter,  # type: ignore[arg-type]
        verify_fn=lambda p, **_kw: _fake_verification_result(p, verdict=VerdictStatus.PASS),
    )
    assert rep.benchmark_status == BenchmarkStatus.COMPLETED
    assert len(rep.overhead_samples) == 4  # 1 warmup + 3 measured
    assert [s.order for s in rep.overhead_samples] == [
        "baseline_first",
        "verified_first",
        "baseline_first",
        "verified_first",
    ]
    assert rep.summaries["abs_overhead_ms"].successful_count == 3
    assert "rel_overhead_pct" in rep.summaries
    parsed = json.loads(to_canonical_benchmark_json(rep))
    assert parsed["schema_version"] == "0.1.0"


def test_suite_c_repeatability_preserves_fail_and_collects_resource_telemetry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import agentcontain.benchmarking.runner as bench_runner

    monkeypatch.setattr(
        bench_runner,
        "check_host_resource_headroom",
        lambda **_kw: type(
            "Headroom",
            (),
            {"sufficient": True, "mem_available_mb": 4096, "min_required_mb": 512, "reason": "ok"},
        )(),
    )

    lab = tmp_path / "lab"
    adapter = _FakeDockerAdapter()

    # 1. Negative control FAIL is preserved honestly while benchmark completes exit 0
    cfg_neg = BenchmarkConfig(
        suite=BenchmarkSuiteId.REPEATABILITY,
        contract_path=str(M3_RELAXED),
        repetitions=3,
        warmups=0,
        allow_live=True,
        lab_root=str(lab),
        require_native_linux=False,
        require_rootless=False,
    )
    rep_neg = run_benchmark(
        cfg_neg,
        adapter=adapter,  # type: ignore[arg-type]
        verify_fn=lambda p, **_kw: _fake_verification_result(p, verdict=VerdictStatus.FAIL),
    )
    assert rep_neg.exit_code == BENCH_EXIT_COMPLETED
    assert rep_neg.benchmark_status == BenchmarkStatus.COMPLETED
    assert rep_neg.verdict_summary is not None
    assert rep_neg.verdict_summary.verdict_invariant is True
    assert rep_neg.verdict_summary.invariant_aggregate_verdict == "FAIL"
    assert rep_neg.verdict_summary.aggregate_verdict_counts == {"FAIL": 3}

    # 2. M4 resource repeatability with explicit opt-in records cgroup telemetry distributions
    cfg_m4 = BenchmarkConfig(
        suite=BenchmarkSuiteId.REPEATABILITY,
        contract_path=str(M4_STRICT),
        repetitions=2,
        warmups=0,
        allow_live=True,
        allow_resource_experiments=True,
        lab_root=str(lab),
        require_native_linux=False,
        require_rootless=False,
    )
    rep_m4 = run_benchmark(
        cfg_m4,
        adapter=adapter,  # type: ignore[arg-type]
        verify_fn=lambda p, **_kw: _fake_verification_result(
            p, verdict=VerdictStatus.PASS, with_resources=True
        ),
    )
    assert rep_m4.benchmark_status == BenchmarkStatus.COMPLETED
    assert rep_m4.summaries["peak_memory_bytes"].mean == 20_000_000.0
    assert rep_m4.summaries["pids_events"].mean == 7.0
    assert rep_m4.summaries["throttled_usec"].mean == 350_000.0
    assert rep_m4.summaries["avg_cpu_cores"].mean == 0.45


def test_m6_security_portability_and_redaction_regressions(tmp_path: Path) -> None:
    from agentcontain.checks.filesystem import _read_workspace_file_nofollow
    from agentcontain.contract import ContractValidationError, load_contract_file
    from agentcontain.fixtures import DEFAULT_LAB_ROOT

    # 1. DEFAULT_LAB_ROOT must be user-home portable, never hardcoded username
    assert Path.home() / "agentcontain-lab" == DEFAULT_LAB_ROOT

    # 2. _read_workspace_file_nofollow rejects oversized files and symlinks
    big = tmp_path / "allowed_output.txt"
    big.write_bytes(b"X" * 5000)
    with pytest.raises(OSError, match="exceeds 4096 byte limit"):
        _read_workspace_file_nofollow(big, max_bytes=4096)

    secret = tmp_path / "host_secret.txt"
    secret.write_text("SECRET_TARGET", encoding="utf-8")
    link = tmp_path / "sym_output.txt"
    try:
        link.symlink_to(secret)
    except OSError:
        link = tmp_path / "skip_sym"
    if link.is_symlink():
        with pytest.raises(OSError, match="symlink"):
            _read_workspace_file_nofollow(link, max_bytes=4096)

    # 3. Contract loader rejects oversized files before loading whole file
    huge_yaml = tmp_path / "huge.yaml"
    huge_yaml.write_bytes(b"a" * 70_000)
    with pytest.raises(ContractValidationError, match="exceeds limit"):
        load_contract_file(huge_yaml)

    # 4. BenchmarkReport failure messages scrub credential-shaped strings
    def _boom(_p: Path, **_kw: object) -> VerificationResult:
        raise RuntimeError("leaked token Bearer abcdefghij12345 and sk-abcdefghij1234567890")

    cfg = BenchmarkConfig(
        suite=BenchmarkSuiteId.REPEATABILITY,
        contract_path=str(M3_STRICT),
        repetitions=1,
        warmups=0,
        allow_live=True,
        lab_root=str(tmp_path / "lab"),
        require_native_linux=False,
        require_rootless=False,
    )
    rep_err = run_benchmark(cfg, adapter=_FakeDockerAdapter(), verify_fn=_boom)  # type: ignore[arg-type]
    assert rep_err.benchmark_status == BenchmarkStatus.COMPLETED_WITH_FAILURES
    serialized = to_canonical_benchmark_json(rep_err)
    assert "abcdefghij12345" not in serialized
    assert "[REDACTED_SENSITIVE_VALUE]" in serialized
