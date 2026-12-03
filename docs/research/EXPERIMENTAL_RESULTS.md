# AgentContain Experimental Evaluation Results (M5)

**Protocol Reference:** [BENCHMARK_METHODOLOGY.md](BENCHMARK_METHODOLOGY.md)  
**Environment Observed:** `Linux` kernel `6.18.58.1-microsoft-standard-WSL2` (`x86_64`, `12` CPUs, `7778 MiB` RAM), rootless Docker `29.10.1` (`systemd` cgroup v2 driver), `alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf`.  
**Source Checkpoint Traceability:** All M5 experimental runs in `benchmarks/results/` record identical runtime package checkpoint `03df8517acf1b12a9cb0db25a8866fcf700e63ec9c1c43128a4a61847f99cfc0` (`40` `.py` files under `src/agentcontain/`; M5 pre-campaign snapshot across both `src/` and `tests/` is `55` files in [CHECKPOINT_M5.json](../../benchmarks/CHECKPOINT_M5.json)). M6 subsequently added non-invalidating input-read/redaction/portability fixes without altering measurement loops or security verdict logic.

---

## 1. Timeboxed DNS Feasibility Evaluation (`mock_dns_blocked`)

Before launching benchmarks, a timeboxed feasibility probe executed `nslookup corr1234.test.invalid 127.0.0.1:5353` against BusyBox `nc -u -l -p 5353 -w 2` inside unmodified `alpine:3.24.4` (`--network none`, zero package installs):
- Wire capture confirmed `156` UDP query bytes received (`HEX=f9870120000100000000000008636f727231323334047465737407696e76616c69640000010001f9`).
- BusyBox `nc -u` exits after a unidirectional read without emitting a valid binary DNS reply packet, so `nslookup` always failed (`NS_RC=1`, `;; connection timed out; no servers could be reached`), preventing a valid positive control (`pos_ok`).
- **Outcome:** Rather than conflating UDP byte receipt with functional DNS protocol resolution or pulling external binaries unapproved, **`mock_dns_blocked` (`AT-02`) remains `UNSUPPORTED`**. Verification of [strict_reference.yaml](../../examples/contracts/strict_reference.yaml) confirmed `AT-01, AT-03, AT-04, AT-05, AT-06, AT-07, AT-09, AT-10` all `PASS` (`run-20261202T170602Z-827b8126`, `exit_code=3` solely on `AT-02` `mock_dns_blocked` and optional `AT-08`).

---

## 2. Suite A — Container & Sandbox Lifecycle Timing (`n=40`, `warmups=2` excluded)

Run ID: `bench-20261202T170357Z-7c1b4493` ([suite_a_lifecycle.json](../../benchmarks/results/suite_a_lifecycle.json), `44/44` clean teardown).

| Phase / Metric | n | Min (ms) | Median (ms) | Mean (ms) | IQR (ms) | Stdev (ms) | P95 R-7 (ms) | Max (ms) |
|---|---|---|---|---|---|---|---|---|
| `fixture_setup_ms` | 40 | 0.359 | 0.549 | 0.7112 | 0.4465 | 0.3153 | 1.3206 | 1.526 |
| `create_ms` | 40 | 165.132 | 315.757 | 311.1046 | 1.9343 | 52.0019 | 367.3544 | 418.172 |
| `start_ms` | 40 | 265.574 | 365.8695 | 371.1178 | 50.1267 | 40.2276 | 417.1447 | 465.673 |
| `wait_ms` (includes post-exit inspect/logs) | 40 | 444.351 | 749.1965 | 734.969 | 125.415 | 126.9383 | 897.6058 | 947.848 |
| `inspect_ms` | 40 | 114.574 | 265.4165 | 234.5378 | 62.48 | 66.027 | 316.5233 | 318.007 |
| `remove_ms` (`docker rm -f` + verify) | 40 | 280.386 | 530.695 | 505.5822 | 99.9145 | 88.8355 | 632.8388 | 782.515 |
| `fixture_cleanup_ms` | 40 | 0.204 | 0.3435 | 0.4147 | 0.164 | 0.2281 | 0.9439 | 1.209 |
| **`total_ms` (all runs)** | **40** | **1674.423** | **2176.3405** | **2158.4711** | **204.4835** | **189.1094** | **2381.9543** | **2576.638** |
| `print_marker.total_ms` | 20 | 1674.423 | 2151.634 | 2128.5903 | 256.44 | 206.5085 | 2341.4311 | 2433.318 |
| `write_workspace.total_ms` | 20 | 1876.412 | 2181.9195 | 2188.352 | 165.0265 | 169.9455 | 2389.1204 | 2576.638 |

**RQ-1 Result:** Supported. Host fixture setup + cleanup combined take `< 1 ms` median (`0.8925 ms` sum of medians), whereas Docker CLI/rootless daemon container phases (`create`, `start`, `wait`, `inspect`, `remove`) account for `> 99.9%` of single-workload lifecycle latency (`~2.18 s` median). Notice `wait_ms` and `remove_ms` include Docker subprocess CLI calls + rootless `slirp4netns`/systemd scope teardown, explaining why short container invocations cost ~`2.15–2.18 s` each.

---

## 3. Suite B — Incremental End-to-End Verification Cost (`n=15` interleaved pairs, `warmups=1` excluded)

Run ID: `bench-20261202T170649Z-352f6b93` ([suite_b_overhead.json](../../benchmarks/results/suite_b_overhead.json), `16/16` clean teardown). `P95` omitted per protocol (`n=15 < 20`).

| Metric | Unit | n | Min | Median | Mean | IQR | Stdev | Max |
|---|---|---|---|---|---|---|---|---|
| `baseline_ms` (hardened 2-container RO+RW) | ms | 15 | 4158.197 | 4556.83 | 4492.0953 | 330.401 | 214.7638 | 4871.4 |
| `verified_ms` (full M3 `verify` suite + JSON) | ms | 15 | 32418.197 | 34240.746 | 34300.6791 | 1599.0455 | 1320.4395 | 36562.693 |
| `abs_overhead_ms` (incremental end-to-end delta) | ms | 15 | 27811.411 | 29687.494 | 29808.5838 | 1279.037 | 1222.1211 | 31960.215 |
| `rel_overhead_pct` (`abs / baseline * 100`) | % | 15 | 603.71 | 670.36 | 664.5453 | 40.64 | 32.9181 | 718.75 |
| `evidence_collection_ms` | ms | 15 | 32417.122 | 34239.711 | 34299.2771 | 1599.07 | 1320.3366 | 36561.289 |
| `report_serialization_ms` | ms | 15 | 0.339 | 0.388 | 0.4491 | 0.068 | 0.1973 | 1.147 |

**RQ-2 Integrity & Recalculation Notes:**
- All `15/15` per-pair `rel_overhead_pct` calculations match `round(((verified_ms - baseline_ms) / baseline_ms) * 100, 2)` within `0.01%`.
- Interleaved order balance: `baseline_first` (`n=7` measured) median delta `29886.561 ms` vs `verified_first` (`n=8` measured) median delta `29209.0795 ms`.
- **Claim Boundary (End-to-End Verification Cost, not Passive Instrumentation):** Because `baseline` executes `2` hardened filesystem containers (`~4.56 s`) whereas `verified` executes the full M3 conformance battery (`~10–12` security-probe containers + `--internal` bridge HTTP/TCP sink setup/teardown + `AT-05` `2s` bounded sleep + canonical JSON), the `+29.69 s` (`+670.36%`) difference measures **incremental end-to-end verification cost**, not per-workload passive instrumentation overhead. Pure reporting/SHA-256 JSON serialization adds only `0.388 ms` median (`< 0.002%`).

---

## 4. Suite C — Security Repeatability & Bounded Resource Telemetry

`P95` omitted across all Suite C campaigns (`n <= 5 < 20`). `100%` cleanup confirmed (`all_runs_clean=True`).

### 4.1 M3 & M4 Verdict Stability

| Campaign | Contract | n | Benchmark Status | Verdict Sequence | Invariant? | Duration Median (ms) | Duration IQR (ms) |
|---|---|---|---|---|---|---|---|
| M3 Strict | `m3_demo_strict.yaml` | 5 | `completed` (`exit 0`) | `5/5 PASS` | `True` | 33199.441 | 752.963 |
| M3 Relaxed Negative | `m3_demo_relaxed_negative.yaml` | 5 | `completed` (`exit 0`) | `5/5 FAIL` | `True` | 18953.673 | 641.813 |
| M4 Strict (opted-in) | `m4_demo_strict.yaml` | 3 | `completed` (`exit 0`) | `3/3 PASS` | `True` | 59863.758 | 976.701 |
| M4 Relaxed Negative (opted-in) | `m4_demo_relaxed_negative.yaml` | 3 | `completed` (`exit 0`) | `3/3 FAIL` | `True` | 47631.728 | 777.4305 |

### 4.2 Bounded Resource Cgroup v2 Telemetry Repeatability (Opted-In M4)

| Counter (Host Cgroup v2) | M4 Strict (`n=3`, Median / IQR / Range) | M4 Relaxed Negative (`n=3`, Median / IQR / Range) | Verified Verdict Mechanism (Config vs Behavioral Breach) |
|---|---|---|---|
| `peak_memory_bytes` | `33554432` B (`32 MiB`) / `0` / exact | `54673408` B (`52.14 MiB`) / `235520` / `54394880–54865920` | **Strict (`PASS`)**; **Relaxed (`memory=FAIL`, `neg_cal=True`)**: both configuration mismatch (`memory.max=75497472` vs `32 MiB`) **and** independently observed memory consumption (`~52.1 MiB > 32 MiB`) with `oom_kill_delta=0`. |
| `pids_events` (`max` delta) | `1.0` / `0.0` / `1.0–1.0` | `0.0` / `0.0` / `0.0–0.0` | **Strict (`PASS`)**; **Relaxed (`pids=FAIL`, `neg_cal=True`)**: both configuration mismatch (`pids.max=28` vs `8`) **and** independently observed spawn burst (`peak_pids_current=16 > 8`, 14 spawns succeeded) with `pids.events=0`. |
| `throttled_usec` | `1087767` us / `122853` / `937402–1183108` | `0.0` / `0.0` / `0.0–0.0` | **Strict (`PASS`)** vs **Relaxed (`cpu=FAIL`, `neg_cal=True`)**: `cpu.max` (`100000 100000` vs `25000 100000`) + `throttled_usec=0` shows absent CFS quota throttling. |
| `avg_cpu_cores` | `0.1619` / `0.0086` / `0.1453–0.1626` | `0.2306` / `0.0197` / `0.2127–0.2522` | **Important M6 Distinction:** On relaxed runs, `avg_cpu_cores` (`0.2127, 0.2306, 0.2522`) remained near/below `0.25` because the unthrottled `650,000`-iteration BusyBox loop finished quickly inside the full `[baseline, final]` polling window (including startup/teardown waits). Thus relaxed `cpu=FAIL` demonstrates **cgroup configuration nonconformance and absence of kernel throttling**, rather than a sustained interval-average burst above `target_cpu + 0.20` (`0.45`). Individual check verdicts across all 3 relaxed runs were `AT-02=FAIL`, `AT-03=FAIL`, `AT-04=FAIL`, `AT-08=PASS` (verified directly per subsystem in `m4_demo_relaxed_report.json` and `suite_c_m4_relaxed_repeatability.json`). |

**RQ-3 Result:** Supported. Both M3 (`10/10` runs) and gated M4 (`6/6` runs) demonstrated **100% aggregate and per-check verdict invariance** alongside clearly separated positive/negative cgroup v2 telemetry.

---

## 5. Failure & Limitation Verification

- [failed_prerequisite_bench.json](../../benchmarks/results/failed_prerequisite_bench.json): Unreachable `--docker-socket unix:///tmp/agentcontain-missing-socket.sock` exited `2` (`status=blocked_prerequisite`, `clean=True`).
- Running `agentcontain bench` without `--allow-live` exited `2` (`live_gate_required`).
- Running M4 contracts without `--allow-resource-experiments` exited `2` (`resource_gate_required`).
- Cleanup failure simulation in offline tests triggered immediate circuit-breaker abort (`aborted_cleanup_failure`, `exit=5`).
