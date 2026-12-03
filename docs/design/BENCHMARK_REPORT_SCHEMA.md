# AgentContain Benchmark Report Schema (`v0.1`)

**Document ID:** `BENCHMARK_REPORT_SCHEMA`  
**Schema Version:** `0.1.0`  
**Module:** `src/agentcontain/benchmarking/models.py`

---

## 1. Design Principles

1. **Strict Validation:** All models use Pydantic v2 `BaseModel` with `extra="forbid"`, `strict_types` where practical, and deterministic JSON serialization (`model_dump(mode="json")`, sorted keys optional/canonical helper `to_canonical_benchmark_json`).
2. **Separation of Benchmark Status vs Security Conformance:**
   - `benchmark_status`: `"completed" | "completed_with_failures" | "aborted_cleanup_failure" | "blocked_prerequisite"`
   - Exit codes:
     - `0`: Benchmark completed cleanly with zero measurement/cleanup errors (`completed`). Note: Even if a negative-control contract evaluates to security verdict `FAIL` or `strict_reference.yaml` evaluates to `UNSUPPORTED`, a **benchmark run** measuring repeatability that completes all requested repetitions cleanly produces `completed` (`exit 0`) while accurately recording `FAIL` / `UNSUPPORTED` inside `repeatability_samples` and `verdict_counts`!
     - `2`: Invalid configuration, safety gate violation (missing `--allow-live` or `--allow-resource-experiments`), or prerequisite/contract error before runs begin (`blocked_prerequisite`).
     - `5`: Benchmark aborted due to cleanup failure (`aborted_cleanup_failure`) or completed with runtime execution errors (`completed_with_failures`).
3. **Full Reproducibility Provenance:** Every report captures git/source checkpoint SHA-256 (`src/agentcontain` file hashes or git commit if present), environment details (OS, kernel, architecture, Docker version, rootless status, cgroup driver, image ref/digest, host CPU count, `MemTotal`, `MemAvailable`), benchmark config, raw sample rows, and statistical summaries.

---

## 2. Top-Level Structure (`BenchmarkReport`)

```json
{
  "schema_version": "0.1.0",
  "benchmark_run_id": "bench-20261202T...",
  "suite": "lifecycle | overhead | repeatability",
  "benchmark_status": "completed | completed_with_failures | aborted_cleanup_failure | blocked_prerequisite",
  "created_at_utc": "2026-12-02T...",
  "contract_path": "examples/contracts/m3_demo_strict.yaml",
  "contract_name": "...",
  "contract_sha256": "...",
  "source_checkpoint_sha256": "...",
  "config": { "...": "BenchmarkConfig" },
  "environment": { "...": "BenchmarkEnvironment" },
  "lifecycle_samples": [ "...LifecycleTimingSample..." ],
  "overhead_samples": [ "...OverheadComparisonSample..." ],
  "repeatability_samples": [ "...RepeatabilitySample..." ],
  "summaries": { "<metric_name>": "StatisticalSummary" },
  "verdict_summary": { "...": "RepeatabilityAggregateSummary (optional)" },
  "cleanup_summary": {
    "iterations_checked": 20,
    "all_clean": true,
    "leftover_detections": 0,
    "aborted_on_cleanup_failure": false
  },
  "failures": [
    {
      "iteration": 0,
      "phase": "create | wait | cleanup | verify",
      "error_code": "...",
      "message": "..."
    }
  ],
  "claim_limitations": [
    "Measured on single-host WSL2 rootless Docker with synthetic Alpine probes..."
  ]
}
```

---

## 3. Suite-Specific Sample Schemas

### 3.1 `LifecycleTimingSample` (`suite = "lifecycle"`)
- `iteration`: `int` (`0`-indexed within measured or warmup sequence)
- `is_warmup`: `bool`
- `workload_id`: `str` (`"print_marker" | "write_workspace"`)
- `success`: `bool`
- `exit_code`: `int | null`
- `all_resources_removed`: `bool`
- `fixture_setup_ms`: `float | null`
- `create_ms`: `float | null`
- `start_ms`: `float | null`
- `wait_ms`: `float | null`
- `inspect_ms`: `float | null`
- `remove_ms`: `float | null`
- `fixture_cleanup_ms`: `float | null`
- `total_ms`: `float | null`
- `error_code`: `str | null`
- `error_message`: `str | null`

### 3.2 `OverheadComparisonSample` (`suite = "overhead"`)
- `iteration`: `int`
- `is_warmup`: `bool`
- `order`: `"baseline_first" | "verified_first"`
- `success`: `bool`
- `all_resources_removed`: `bool`
- `baseline_ms`: `float | null`
- `verified_ms`: `float | null`
- `abs_overhead_ms`: `float | null` (`verified_ms - baseline_ms`)
- `rel_overhead_pct`: `float | null` (`(abs_overhead_ms / baseline_ms) * 100.0`)
- `evidence_collection_ms`: `float | null`
- `report_serialization_ms`: `float | null`
- `verified_verdict`: `str | null` (`PASS | FAIL | UNSUPPORTED | INCONCLUSIVE | ERROR`)
- `error_code`: `str | null`
- `error_message`: `str | null`

### 3.3 `RepeatabilitySample` (`suite = "repeatability"`)
- `iteration`: `int`
- `is_warmup`: `bool`
- `run_id`: `str | null`
- `success`: `bool`
- `all_resources_removed`: `bool`
- `aggregate_verdict`: `str | null` (`PASS | FAIL | UNSUPPORTED | INCONCLUSIVE | ERROR`)
- `check_verdicts`: `dict[str, str]` (`check_id -> verdict`)
- `verdict_counts`: `dict[str, int]`
- `duration_ms`: `float | null`
- `report_serialization_ms`: `float | null`
- `peak_memory_bytes`: `int | null`
- `pids_events`: `int | null`
- `throttled_usec`: `int | null`
- `avg_cpu_cores`: `float | null`
- `error_code`: `str | null`
- `error_message`: `str | null`

### 3.4 `StatisticalSummary`
- `unit`: `str` (`"ms" | "pct" | "bytes" | "count" | "cores"`)
- `requested_count`: `int`
- `completed_count`: `int`
- `successful_count`: `int`
- `error_count`: `int`
- `missing_count`: `int`
- `percentile_method`: `str` (`"linear_r7"`)
- `min`: `float | null`
- `max`: `float | null`
- `mean`: `float | null`
- `median`: `float | null`
- `stdev`: `float | null` (present only if `successful_count >= 2`)
- `iqr`: `float | null` (present if `successful_count >= 1`; `0.0` for `n == 1`)
- `p95`: `float | null` (present **only if** `successful_count >= 20`)
- `p95_note`: `str | null` (explains why `p95` is omitted when `n < 20`)
