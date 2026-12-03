# AgentContain Benchmark Architecture (`src/agentcontain/benchmarking`)

**Document ID:** `BENCHMARK_ARCHITECTURE`  
**Milestone:** M5  
**Status:** Approved Implementation Architecture

---

## 1. Module Layout

```text
src/agentcontain/benchmarking/
├── __init__.py       # Public exports
├── models.py         # Pydantic v2 models, enums, canonical JSON serializer, exit codes
├── statistics.py     # Pure-Python deterministic summary & R-7 quantile/IQR/P95 helpers
├── metrics.py        # High-resolution monotonic phase timers, host telemetry, checkpoint hashing
└── runner.py         # Suite A (lifecycle), Suite B (overhead), Suite C (repeatability) runners + CSV export
```

---

## 2. Key Architectural Boundaries

1. **Isolation from Production Conformance Verdicts:**
   - `benchmarking/` wraps `DockerAdapter` and `verify_contract_execution` as a client.
   - It never weakens `strict_reference.yaml`, never filters out `FAIL`/`UNSUPPORTED`/`INCONCLUSIVE` outcomes, and never alters conformance verdict evaluation logic.

2. **Safety & Gate Enforcement (Defense in Depth):**
   - **CLI Layer (`cli.py`):** Requires `--allow-live` for all live benchmark runs and `--allow-resource-experiments` when a contract enables `AT-04` resource checks (`resources.memory_limit`, `pids_limit`, `cpu_limit`).
   - **Runner Layer (`runner.py`):** Re-validates both flags independently so Python callers cannot bypass safety gates by calling `run_benchmark(...)` directly without explicit opt-in booleans.
   - **Resource Ceiling Guard:** Before launching any benchmark that touches a live container with `resources` limits, checks `DockerAdapter.read_host_memory_info().mem_available_mib >= 512.0` (matching M4 safety policy).
   - **Cleanup Circuit Breaker:** Every iteration checks container removal and disposable lab run directory removal (`all_resources_removed`). Any cleanup failure records an immediate `aborted_cleanup_failure` report and stops further iterations.

3. **Timing Accuracy & Non-Bias:**
   - Uses `time.perf_counter_ns()` converted to milliseconds (`round(ns / 1_000_000.0, 3)`).
   - Suite B interleaves `baseline` vs `verified` order by iteration parity (`even -> baseline_first`, `odd -> verified_first`).
   - Suite A invokes `create_workload`, `start_workload`, `wait_workload`, `inspect_workload`, and `remove_workload` sequentially on `DockerAdapter` (preserving all container labels and hardening flags) to isolate each phase accurately.

4. **Zero Extra Dependencies:**
   - Statistical calculations use Python stdlib `statistics` (`mean`, `median`, `stdev`) plus deterministic R-7 linear interpolation in `statistics.py`, keeping runtime dependencies limited to `pydantic`, `pyyaml`, and `typer`.

5. **Safe Output Writing:**
   - Reuses `write_report_safely` (symlink/hardlink/atomic checks) from `orchestration/verifier.py` for both JSON reports and optional CSV summaries (`--csv-output`).
