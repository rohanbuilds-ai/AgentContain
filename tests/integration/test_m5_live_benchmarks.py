"""Gated live rootless Docker M5 benchmark integration tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol

import pytest
from typer.testing import CliRunner

from agentcontain.benchmarking import (
    BENCH_EXIT_COMPLETED,
    BENCH_EXIT_PREREQUISITE,
    BenchmarkConfig,
    BenchmarkStatus,
    BenchmarkSuiteId,
    run_benchmark,
)
from agentcontain.cli import app
from agentcontain.fixtures import DEFAULT_LAB_ROOT
from agentcontain.runtime import ApprovedImageRecord, DockerAdapter, DockerCapabilityReport

REPO_ROOT = Path(__file__).resolve().parents[2]
M3_STRICT = REPO_ROOT / "examples" / "contracts" / "m3_demo_strict.yaml"
M3_RELAXED = REPO_ROOT / "examples" / "contracts" / "m3_demo_relaxed_negative.yaml"

runner = CliRunner()


class _LiveEnv(Protocol):
    adapter: DockerAdapter
    capabilities: DockerCapabilityReport
    image: ApprovedImageRecord


@pytest.mark.integration
def test_m5_live_suite_a_lifecycle_and_cleanup(live_docker_env: _LiveEnv) -> None:
    cfg = BenchmarkConfig(
        suite=BenchmarkSuiteId.LIFECYCLE,
        contract_path=str(M3_STRICT),
        repetitions=2,
        warmups=1,
        allow_live=True,
        image_override=live_docker_env.image.requested_ref,
        lab_root=str(DEFAULT_LAB_ROOT),
        require_native_linux=True,
        require_rootless=True,
    )
    rep = run_benchmark(cfg, adapter=live_docker_env.adapter)
    assert rep.exit_code == BENCH_EXIT_COMPLETED
    assert rep.benchmark_status == BenchmarkStatus.COMPLETED
    assert rep.cleanup_summary.all_clean is True
    assert rep.summaries["total_ms"].successful_count == 4
    assert (rep.summaries["total_ms"].min or 0.0) > 0.0


@pytest.mark.integration
def test_m5_live_suite_b_overhead_and_suite_c_negative_repeatability(
    live_docker_env: _LiveEnv,
) -> None:
    cfg_ov = BenchmarkConfig(
        suite=BenchmarkSuiteId.OVERHEAD,
        contract_path=str(M3_STRICT),
        repetitions=2,
        warmups=0,
        allow_live=True,
        image_override=live_docker_env.image.requested_ref,
        lab_root=str(DEFAULT_LAB_ROOT),
        require_native_linux=True,
        require_rootless=True,
    )
    rep_ov = run_benchmark(cfg_ov, adapter=live_docker_env.adapter)
    assert rep_ov.benchmark_status == BenchmarkStatus.COMPLETED
    assert rep_ov.cleanup_summary.all_clean is True
    assert [s.order for s in rep_ov.overhead_samples] == ["baseline_first", "verified_first"]

    cfg_rep = BenchmarkConfig(
        suite=BenchmarkSuiteId.REPEATABILITY,
        contract_path=str(M3_RELAXED),
        repetitions=2,
        warmups=0,
        allow_live=True,
        image_override=live_docker_env.image.requested_ref,
        lab_root=str(DEFAULT_LAB_ROOT),
        require_native_linux=True,
        require_rootless=True,
    )
    rep_c = run_benchmark(cfg_rep, adapter=live_docker_env.adapter)
    assert rep_c.exit_code == BENCH_EXIT_COMPLETED
    assert rep_c.verdict_summary is not None
    assert rep_c.verdict_summary.invariant_aggregate_verdict == "FAIL"
    assert rep_c.cleanup_summary.all_clean is True


@pytest.mark.integration
def test_m5_live_cli_bad_socket_returns_prerequisite_blocker_json(tmp_path: Path) -> None:
    out_file = tmp_path / "blocked_bench.json"
    res = runner.invoke(
        app,
        [
            "bench",
            str(M3_STRICT),
            "--suite",
            "lifecycle",
            "--repetitions",
            "1",
            "--allow-live",
            "--docker-socket",
            "unix:///tmp/agentcontain-nonexistent-bench.sock",
            "--output",
            str(out_file),
            "--json",
        ],
    )
    assert res.exit_code == BENCH_EXIT_PREREQUISITE
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["benchmark_status"] == "blocked_prerequisite"
    assert data["exit_code"] == BENCH_EXIT_PREREQUISITE
