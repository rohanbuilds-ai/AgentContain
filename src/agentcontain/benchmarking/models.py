"""Pydantic v2 data models and exit-code semantics for reproducible M5 benchmarking."""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr

BENCHMARK_SCHEMA_VERSION = "0.1.0"

BENCH_EXIT_COMPLETED = 0
BENCH_EXIT_PREREQUISITE = 2
BENCH_EXIT_INCOMPLETE_OR_FAILED = 5


class _StrictBenchModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class BenchmarkSuiteId(StrEnum):
    """Supported AgentContain M5 benchmark suites."""

    LIFECYCLE = "lifecycle"
    OVERHEAD = "overhead"
    REPEATABILITY = "repeatability"


class BenchmarkStatus(StrEnum):
    """Execution status of a benchmark campaign (distinct from security conformance verdict)."""

    COMPLETED = "completed"
    COMPLETED_WITH_FAILURES = "completed_with_failures"
    ABORTED_CLEANUP_FAILURE = "aborted_cleanup_failure"
    BLOCKED_PREREQUISITE = "blocked_prerequisite"


class BenchmarkConfig(_StrictBenchModel):
    """Validated runtime configuration governing one benchmark campaign."""

    suite: BenchmarkSuiteId
    contract_path: StrictStr
    repetitions: StrictInt = Field(ge=1, le=30)
    warmups: StrictInt = Field(ge=0, le=5)
    allow_live: StrictBool = False
    allow_resource_experiments: StrictBool = False
    max_failures: StrictInt = Field(ge=0, le=10, default=2)
    docker_socket: StrictStr | None = None
    image_override: StrictStr | None = None
    lab_root: StrictStr
    require_native_linux: StrictBool = True
    require_rootless: StrictBool = True


class BenchmarkEnvironment(_StrictBenchModel):
    """Sanitized host, kernel, runtime, image, and source checkpoint metadata."""

    os_name: StrictStr
    kernel_release: StrictStr
    architecture: StrictStr
    cpu_count: StrictInt | None = None
    mem_total_mb: StrictInt | None = None
    mem_available_mb: StrictInt | None = None
    runtime_mode: StrictStr
    docker_version: StrictStr | None = None
    cgroup_driver: StrictStr | None = None
    cgroup_version: StrictStr | None = None
    image_ref: StrictStr | None = None
    image_id: StrictStr | None = None
    repo_digests: tuple[StrictStr, ...] = Field(default_factory=tuple)
    source_checkpoint_sha256: StrictStr
    source_file_count: StrictInt


class StatisticalSummary(_StrictBenchModel):
    """Honest distribution summary preserving missing, error, and sample-size gates."""

    unit: StrictStr
    requested_count: StrictInt = Field(ge=0)
    completed_count: StrictInt = Field(ge=0)
    successful_count: StrictInt = Field(ge=0)
    error_count: StrictInt = Field(ge=0)
    missing_count: StrictInt = Field(ge=0)
    percentile_method: StrictStr = "linear_r7"
    min: StrictFloat | None = None
    max: StrictFloat | None = None
    mean: StrictFloat | None = None
    median: StrictFloat | None = None
    stdev: StrictFloat | None = None
    iqr: StrictFloat | None = None
    p95: StrictFloat | None = None
    p95_note: StrictStr | None = None


class LifecycleTimingSample(_StrictBenchModel):
    """Single-workload monotonic phase timing row for Suite A (lifecycle)."""

    iteration: StrictInt = Field(ge=0)
    is_warmup: StrictBool
    workload_id: StrictStr
    success: StrictBool
    exit_code: StrictInt | None = None
    all_resources_removed: StrictBool
    fixture_setup_ms: StrictFloat | None = None
    create_ms: StrictFloat | None = None
    start_ms: StrictFloat | None = None
    wait_ms: StrictFloat | None = None
    inspect_ms: StrictFloat | None = None
    remove_ms: StrictFloat | None = None
    fixture_cleanup_ms: StrictFloat | None = None
    total_ms: StrictFloat | None = None
    error_code: StrictStr | None = None
    error_message: StrictStr | None = None


class OverheadComparisonSample(_StrictBenchModel):
    """Interleaved matched-pair measurement row for Suite B (verification overhead)."""

    iteration: StrictInt = Field(ge=0)
    is_warmup: StrictBool
    order: Literal["baseline_first", "verified_first"]
    success: StrictBool
    all_resources_removed: StrictBool
    baseline_ms: StrictFloat | None = None
    verified_ms: StrictFloat | None = None
    abs_overhead_ms: StrictFloat | None = None
    rel_overhead_pct: StrictFloat | None = None
    evidence_collection_ms: StrictFloat | None = None
    report_serialization_ms: StrictFloat | None = None
    verified_verdict: StrictStr | None = None
    error_code: StrictStr | None = None
    error_message: StrictStr | None = None


class RepeatabilitySample(_StrictBenchModel):
    """Single conformance execution record for Suite C (security & resource repeatability)."""

    iteration: StrictInt = Field(ge=0)
    is_warmup: StrictBool
    run_id: StrictStr | None = None
    success: StrictBool
    all_resources_removed: StrictBool
    aggregate_verdict: StrictStr | None = None
    check_verdicts: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    verdict_counts: dict[StrictStr, StrictInt] = Field(default_factory=dict)
    duration_ms: StrictFloat | None = None
    report_serialization_ms: StrictFloat | None = None
    peak_memory_bytes: StrictInt | None = None
    pids_events: StrictInt | None = None
    throttled_usec: StrictInt | None = None
    avg_cpu_cores: StrictFloat | None = None
    error_code: StrictStr | None = None
    error_message: StrictStr | None = None


class RepeatabilityAggregateSummary(_StrictBenchModel):
    """Verdict stability summary preserving calibration expectations without suppression."""

    measured_runs: StrictInt = Field(ge=0)
    aggregate_verdicts: tuple[StrictStr, ...] = Field(default_factory=tuple)
    verdict_invariant: StrictBool
    invariant_aggregate_verdict: StrictStr | None = None
    invariant_check_verdicts: StrictBool
    aggregate_verdict_counts: dict[StrictStr, StrictInt] = Field(default_factory=dict)
    all_runs_clean: StrictBool


class CleanupBenchmarkSummary(_StrictBenchModel):
    """Aggregate host/container cleanup tracking across all executed benchmark iterations."""

    iterations_checked: StrictInt = Field(ge=0)
    all_clean: StrictBool
    leftover_detections: StrictInt = Field(ge=0)
    aborted_on_cleanup_failure: StrictBool = False


class BenchmarkFailureRecord(_StrictBenchModel):
    """Recorded failure or prerequisite block during a benchmark run."""

    iteration: StrictInt | None = None
    phase: StrictStr
    error_code: StrictStr
    message: StrictStr


class BenchmarkReport(_StrictBenchModel):
    """Top-level self-contained AgentContain benchmark report (v0.1.0)."""

    schema_version: StrictStr = BENCHMARK_SCHEMA_VERSION
    benchmark_run_id: StrictStr
    suite: BenchmarkSuiteId
    benchmark_status: BenchmarkStatus
    exit_code: StrictInt
    created_at_utc: StrictStr
    contract_path: StrictStr
    contract_name: StrictStr | None = None
    contract_sha256: StrictStr | None = None
    source_checkpoint_sha256: StrictStr
    config: BenchmarkConfig
    environment: BenchmarkEnvironment
    lifecycle_samples: tuple[LifecycleTimingSample, ...] = Field(default_factory=tuple)
    overhead_samples: tuple[OverheadComparisonSample, ...] = Field(default_factory=tuple)
    repeatability_samples: tuple[RepeatabilitySample, ...] = Field(default_factory=tuple)
    summaries: dict[StrictStr, StatisticalSummary] = Field(default_factory=dict)
    verdict_summary: RepeatabilityAggregateSummary | None = None
    cleanup_summary: CleanupBenchmarkSummary
    failures: tuple[BenchmarkFailureRecord, ...] = Field(default_factory=tuple)
    claim_limitations: tuple[StrictStr, ...] = Field(default_factory=tuple)


def to_canonical_benchmark_json(report: BenchmarkReport) -> str:
    """Serialize a BenchmarkReport to deterministic sorted-key JSON."""
    payload = report.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
