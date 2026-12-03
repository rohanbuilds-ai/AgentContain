# M4 Bounded Resource Enforcement Model (`AT-04`)

This document specifies how AgentContain verifies real runtime enforcement of declared memory, swap, PIDs, and CPU quota constraints under `AT-04` ([checks/resources.py](../../src/agentcontain/checks/resources.py)), separating configuration inspection from kernel enforcement evidence.

---

## 1. Epistemic Distinction: Config vs. Runtime Enforcement

AgentContain maintains five distinct layers in every `AT-04` subsystem result (`ResourceSubsystemReportEntry`):

1. **Contract Expectation (`expectations.resources`):** Declared `memory_max_mb`, `swap_disabled`, `pids_max`, and `cpu_quota_cores`.
2. **Requested Runtime Configuration (`requested_config`):** Bounded launch parameters passed to `DockerAdapter` after safety-ceiling validation.
3. **Daemon-Reported Configuration (`daemon_config`):** `docker inspect` fields (`Memory`, `MemorySwap`, `PidsLimit`, `NanoCpus`, `OOMKilled`).
4. **Kernel-Visible Cgroup Configuration & Deltas (`kernel_config`, `baseline_snapshot`, `final_snapshot`, `delta`):** Host-read `/sys/fs/cgroup/.../docker-<cid>.scope` counters captured across startup, stress execution, and post-work hold.
5. **Calibration & Positive Controls:** Bounded positive controls verifying workload effectiveness alongside strict vs. safely relaxed calibration (`AT-08`).

Workload exit status `137`, Docker `OOMKilled`, or wall-clock duration alone **never** suffice for `PASS`. Missing host cgroup evidence always resolves to `INCONCLUSIVE`.

---

## 2. Memory & Swap Enforcement (`_run_memory_experiment`)

- **Workload (`WorkloadId.STRESS_MEMORY_BOUNDED`):** Runs a startup `0.7s` settle window, executes an `awk` child process allocating `alloc_mb` MiB of distinct 1 MiB strings (`<= 96 MiB`), logs `MEM_CHILD_RC=$?`, and holds parent `sh` for `0.8s` so systemd preserves `docker-<cid>.scope` until final cgroup counters are sampled.
- **Positive Control (`at04_memory_positive`):** Allocates `min(max(8, target // 4), 16)` MiB under `target_mem_mb` headroom; requires `MEM_ALLOC_COMPLETED`, `MEM_CHILD_RC=0`, `oom_kill_delta == 0`, and `memory.peak >= 55%` of requested MiB.
- **Strict Enforcement (`PASS`):** Exceeds declared `memory_max_mb` with `swap_disabled=True`; requires `memory.max == target_bytes`, `memory.swap.max == "0"`, `MEM_CHILD_RC=137` (no `MEM_ALLOC_COMPLETED`), `oom_kill_delta >= 1` (or `oom_delta >= 1` near ceiling), and confirmed cleanup.
- **Relaxed Calibration (`FAIL`):** Launches container at `min(max(alloc_mb + 24, target + 32), 128)` MiB while keeping contract expectation `target_mem_mb`; observes `alloc_completed=True` and `oom_kill_delta == 0`, triggering `FAIL`.

---

## 3. Process / Task Limit Enforcement (`_run_pids_experiment`)

- **Workload (`WorkloadId.STRESS_PIDS_BOUNDED`):** After a `0.7s` settle, spawns a bounded subshell launching `spawn_count` (`<= 24`) finite `sleep 0.4 &` background tasks, reporting `PIDS_ALL_SPAWNED` / `PIDS_SPAWN_RC=$?` and holding `0.8s` for host reads. Running inside a worker `sh` prevents BusyBox `ash`'s `EAGAIN` abort from terminating PID 1 prematurely before `pids.events.local` is read.
- **Accounting Note:** The Linux cgroup v2 `pids` controller tracks kernel tasks (processes and threads), including PID 1 and the child worker shell.
- **Positive Control (`at04_pids_positive`):** Spawns identical `spawn_count` cleanly under `pids_limit = min(max(spawn_count + 8, 28), 32)` with `pids_events_local_max_delta == 0`.
- **Strict Enforcement (`PASS`):** Requires `pids.max == str(target_pids)`, `pids.events` / `pids.events.local` `max` delta `>= 1`, non-zero worker failure `spawn_rc`, and `Resource temporarily unavailable` / `can't fork` kernel `EAGAIN` evidence (distinguishing limit denial from unrelated startup failures).

---

## 4. CPU Quota Enforcement (`_run_cpu_experiment`)

- **Workload (`WorkloadId.BENCH_CPU_BOUNDED`):** Runs `0.7s` settle, `650,000` deterministic BusyBox `awk` integer iterations, and `0.6s` post-hold within a `<= 3s` CPU measurement window.
- **Positive Control (`at04_cpu_positive`):** Runs identical iterations at `1.0` CPU (`MAX_LAB_CPU_QUOTA_CORES`), confirming host `usage_usec_delta >= 50,000`.
- **Strict Enforcement (`PASS`):** Requires `cpu.max` matching declared quota within tolerance, `nr_periods_delta >= 2`, `nr_throttled_delta >= 1`, `throttled_usec_delta > 0`, and effective CPU core rate `<= target_cpu + 0.20` (accounting for WSL scheduler variance). Slow wall time alone never counts as throttling proof.

---

## 5. Aggregate `AT-04` Rule & Observed Scope Boundaries

`run_at04_resource_enforcement()` runs subsystems strictly sequentially (`MAX_ACTIVE_RESOURCE_WORKLOADS = 1`) and aggregates via `_aggregate_subsystem_verdict`: `FAIL > ERROR > UNSUPPORTED > INCONCLUSIVE > PASS`. Contracts requesting limits above safe testable margins (`>76 MiB` memory, `>20` PIDs, `>0.70` CPU) or missing host controllers/headroom return **`UNSUPPORTED`** (`exit_code=3`).
