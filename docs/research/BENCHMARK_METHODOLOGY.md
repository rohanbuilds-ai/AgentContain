# AgentContain Benchmark Methodology

**Document ID:** `BENCHMARK_METHODOLOGY`  
**Version:** `0.1.0`  
**Milestone:** M5 — DNS Coverage Closure, Reproducible Benchmarking and Experimental Evaluation  
**Status:** Predefined Experimental Protocol (authored prior to M5 campaign execution)

---

## 1. Purpose and Scope

This document defines the predefined experimental protocol for evaluating AgentContain's lifecycle performance, verification overhead, and conformance repeatability against local rootless Docker on Linux.

It strictly governs:
- Benchmark suites (`lifecycle`, `overhead`, `repeatability`)
- Research questions and falsifiable hypotheses
- Exact measurement boundaries, warmups, repetitions, and interleaving
- Statistical summary rules, outlier treatment, and sample-size gates
- Hard resource safety limits and explicit operator gates
- Claim boundaries and non-claims

---

## 2. Research Questions & Hypotheses

| ID | Research Question | Measurable Hypothesis | Outcome Scope |
|---|---|---|---|
| **RQ-1** | How is total single-workload containment lifecycle time distributed across fixture setup, container creation, startup, execution wait, inspection, removal, and fixture cleanup under hardened rootless Docker? | Container creation (`create_ms`), startup (`start_ms`), and teardown (`remove_ms`) dominate short benign workload lifecycle time compared to host fixture I/O (`fixture_setup_ms`, `fixture_cleanup_ms`). | Rootless Docker (`unix:///run/user/1000/docker.sock`), Alpine `3.24.4`, WSL2 Ubuntu 24.04 |
| **RQ-2** | What additional wall-clock latency does AgentContain's independent evidence collection and deterministic conformance evaluation add over an identically hardened raw Docker execution? | Independent evidence collection (`TrustedHostCollector` + SHA-256 verification + host workspace artifact check + `build_conformance_report` + canonical JSON serialization) introduces measurable positive overhead (`abs_overhead_ms > 0`), remaining bounded below raw lifecycle latency for non-stress checks. | Interleaved matched pairs (`baseline` vs `verified`) under identical container hardening flags |
| **RQ-3** | Are AgentContain security conformance verdicts and host-observed cgroup/filesystem counters repeatable across independent repetitions, including positive (`strict`) and negative (`relaxed`) calibration controls? | Aggregate and per-check conformance verdicts (`PASS`, `FAIL`, `UNSUPPORTED`, `INCONCLUSIVE`, `ERROR`) remain 100% invariant across repetitions for identical contracts, while host cgroup v2 counters (`peak_memory_bytes`, `pids_events`, `throttled_usec`, `avg_cpu_cores`) exhibit bounded, observable variance. | Pre-calibrated M3 (offline+live security) and M4 (bounded resource) contracts |

---

## 3. Experimental Suites and Matched Boundaries

### 3.1 Suite A — `lifecycle` (Container Phase Breakdown)

Measures phase-by-phase wall-clock timing (`time.perf_counter_ns() / 1_000_000.0`) of an isolated hardened container execution through `DockerAdapter`:

- **Workloads measured per repetition:**
  1. `print_marker`: Minimal process lifecycle in hardened read-only container (`--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--pids-limit`, `--memory`, `--cpus`).
  2. `write_workspace`: Same hardened container plus host lab workspace preparation and host-visible write/cleanup verification.
- **Phase decomposition (non-overlapping adapter calls, monotonic clock):**
  1. `fixture_setup_ms`: Prepare disposable per-run lab directory and bind fixture permissions (`0o711`/`0o1777`).
  2. `create_ms`: `DockerAdapter.create_workload(...)` (`docker create`).
  3. `start_ms`: `DockerAdapter.start_workload(...)` (`docker start`).
  4. `wait_ms`: `DockerAdapter.wait_workload(...)` (container exit wait + initial exit-status inspect/logs retrieval as implemented by `DockerAdapter.wait_workload`). *Note: Because `DockerAdapter.wait_workload` retrieves exit inspect/log state internally, `inspect_ms` measures an explicit post-wait `DockerAdapter.inspect_workload` call rather than duplicating `wait_ms`'s internal inspect.*
  5. `inspect_ms`: Explicit `DockerAdapter.inspect_workload(...)` (`docker inspect`).
  6. `remove_ms`: `DockerAdapter.remove_workload(...)` (`docker rm -f` + verification).
  7. `fixture_cleanup_ms`: Removal of disposable run directory + verification (`all_resources_removed`).
  8. `total_ms`: End-to-end monotonic wall-clock span of phases 1–7.
- **Default campaign parameters:** `warmups = 2`, `repetitions = 20` per contract campaign.

### 3.2 Suite B — `overhead` (Incremental End-to-End Verification Cost vs Hardened Baseline)

Measures the **incremental end-to-end latency** of AgentContain's complete conformance verification battery compared to a **hardened two-container baseline** (never an insecure baseline without hardening flags):

- **Baseline (`A_i`, `baseline_ms`):** Executes `READ_FIXTURE` + `WRITE_WORKSPACE` (`2` hardened containers with identical `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, memory/PID/CPU limits) plus disposable lab setup/cleanup.
- **Verified (`B_i`, `verified_ms`):** Executes the complete `verify_contract_execution(...)` security suite (~10–12 probe containers, isolated `--internal` bridge HTTP/TCP sink setup/teardown, positive/negative calibration, `AT-05` bounded sleep, and host SHA-256 verification) plus canonical JSON serialization timing (`report_serialization_ms`). Note: Because `B_i` exercises a multi-probe security battery rather than wrapping the identical 2-container baseline with passive telemetry, `abs_overhead_ms` / `rel_overhead_pct` quantify **incremental end-to-end verification cost** rather than per-workload instrumentation overhead.
- **Bias mitigation (Interleaving):** Pairs alternate execution order cleanly per index `i`:
  - Even `i` (`0, 2, 4, ...`): `A_i` (baseline) then `B_i` (verified)
  - Odd `i` (`1, 3, 5, ...`): `B_i` (verified) then `A_i` (baseline)
  This distributes cache warming, thermal drift, and background WSL2 scheduling noise symmetrically across both arms.
- **Derived metrics:**
  - `abs_overhead_ms = verified_ms - baseline_ms` (may be negative on noisy runs due to WSL2 scheduling jitter; never clamped to `0`).
  - `rel_overhead_pct = (abs_overhead_ms / baseline_ms) * 100.0` (only computed when `baseline_ms > 0`).
- **Default campaign parameters:** `warmups = 1` pair, `repetitions = 15` matched interleaved pairs.

### 3.3 Suite C — `repeatability` (Conformance & Calibration Stability)

Executes complete `verify_contract_execution(...)` runs across `R` independent repetitions using clean per-repetition run IDs and lab directories:

- **Default non-resource repeatability (`allow_resource_experiments=False`):**
  - `examples/contracts/m3_demo_strict.yaml`: `repetitions = 5`, `warmups = 0`
  - `examples/contracts/m3_demo_relaxed_negative.yaml`: `repetitions = 5`, `warmups = 0`
- **Gated bounded resource repeatability (`allow_resource_experiments=True` required):**
  - `examples/contracts/m4_demo_strict.yaml`: `repetitions = 3`, `warmups = 0`
  - `examples/contracts/m4_demo_relaxed_negative.yaml`: `repetitions = 3`, `warmups = 0`
- **Recorded per-run data:**
  - Aggregate contract verdict, per-check verdicts (`check_id -> verdict`)
  - Verdict counts (`PASS`, `FAIL`, `UNSUPPORTED`, `INCONCLUSIVE`, `ERROR`)
  - M4 host-observed resource counters where present (`peak_memory_bytes`, `pids_events`, `throttled_usec`, `avg_cpu_cores`)
  - Total run wall-clock `duration_ms` and post-run `all_resources_removed` flag

---

## 4. Statistical Rules & Percentile Conventions

1. **Zero silent fabrication:** Warmup iterations (`is_warmup=True`) are recorded for transparency or count attribution and **excluded** from summary statistics.
2. **Failed / missing iterations:** Every metric summary records:
   - `requested_count`: planned measured repetitions
   - `completed_count`: iterations executed
   - `successful_count`: valid numeric observations included in statistics
   - `error_count`: failed iterations excluded from timing distribution
   - `missing_count`: uncollected / aborted observations
3. **Summary metrics computed over `successful_count` observations:**
   - `min`, `max`, `mean` (`statistics.mean`), `median` (`statistics.median`)
   - `stdev`: sample standard deviation (`statistics.stdev`, `ddof=1`), **`null` when `n < 2`**
   - `iqr`: interquartile range `Q3 - Q1`, computed via **R-7 linear interpolation** (matches NumPy/R `type=7`); `0.0` if `n == 1`, `null` if `n == 0`
   - `p95`: 95th percentile via **R-7 linear interpolation**, **reported as `null` whenever `n < 20`** (with `p95_note` explaining insufficient sample size `n < 20` to avoid misleading tail claims from small batches)
4. **Outlier policy:** No automatic trimming or Winsorization. All valid non-warmup measurements remain in raw arrays and summaries. Extreme points are inspected rather than deleted.
5. **Preserved non-passing verdicts:** `FAIL`, `UNSUPPORTED`, `INCONCLUSIVE`, and `ERROR` security verdicts are valid conformance outcomes in Suite C and never suppressed or converted into passing scores.

---

## 5. Safety Limits & Execution Gates

1. **No implicit live execution:** `agentcontain bench` refuses to run live Docker benchmarks unless `--allow-live` is explicitly specified.
2. **No implicit resource pressure:** Contracts containing `resources.*` / `AT-04` pressure checks or resource-repeatability configurations are **refused** unless `--allow-resource-experiments` is explicitly passed.
3. **Hard M4 resource safety ceilings inherited unchanged:**
   - Active stress containers: `1` (never parallel resource stress)
   - Container memory cap: `<= 128 MiB`, probe allocation `<= 96 MiB`
   - Container PIDs limit: `<= 32`, probe spawn count `<= 24`
   - CPU quota cap: `<= 1.0` CPU, probe window `<= 3.0s`, wall timeout `<= 15s`
   - Pre-run host `MemAvailable >= 512 MiB` required before starting or continuing resource stress
4. **Hard repetition & failure bounds:**
   - `repetitions` bounded to `1..30` (`warmups` bounded to `0..5`) to prevent accidental unbounded loops on WSL2.
   - `max_failures` failure budget (default `2`) stops remaining repetitions on consecutive/cumulative runtime failures.
   - **Cleanup-failure circuit breaker:** If `all_resources_removed == False` on any iteration, the campaign **immediately aborts** remaining iterations, records `cleanup_failure_abort=True`, and exits non-zero (`exit 5`).

---

## 6. Claim Scope & Limitations

Measurements gathered under this protocol apply strictly to:
- **Host:** Windows 11 + WSL2 Ubuntu 24.04 (`MemTotal ~ 7.78 GiB`), single local developer machine
- **Runtime:** Local rootless Docker (`29.x`, `systemd` cgroup v2 driver, `cgroupns`, built-in `seccomp`, AppArmor disabled on host)
- **Workload:** Synthetic deterministic Alpine `3.24.4` probes — not multi-container production microservices or gVisor/Firecracker/Kata runtimes
- **DNS coverage:** `mock_dns_blocked` (`AT-02`) remains `UNSUPPORTED` on unmodified `alpine:3.24.4` BusyBox (confirmed in pre-campaign feasibility check) and is never benchmarked as supported.
