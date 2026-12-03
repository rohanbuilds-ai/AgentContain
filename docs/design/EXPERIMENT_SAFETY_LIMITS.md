# M4 Experiment Safety Limits (`safety.py`)

All bounded M4 resource experiments enforce hard-coded laboratory safety ceilings defined in [checks/safety.py](../../src/agentcontain/checks/safety.py). These ceilings cannot be raised via untrusted YAML contracts, environment variables, or relaxed calibration profiles.

---

## 1. Enforced Laboratory Safety Ceilings

| Ceiling Constant | Enforced Limit | Scope / Rationale |
|---|---|---|
| `MAX_ACTIVE_RESOURCE_WORKLOADS` | `1` | Strictly sequential execution; prevents concurrent resource contention or host slowdown. |
| `MAX_LAB_CONTAINER_MEMORY_MB` | `128` MiB | Hard upper bound on container `--memory` for both strict and relaxed pressure runs. |
| `MAX_SYNTHETIC_ALLOCATION_MB` | `96` MiB | Maximum bounded anonymous allocation (`STRESS_MEMORY_BOUNDED`). |
| `MAX_LAB_PIDS_LIMIT` | `32` | Maximum container `--pids-limit` across positive control and relaxed calibration runs. |
| `MAX_CHILD_TASK_ATTEMPTS` | `24` | Finite non-recursive child spawn loop cap (`STRESS_PIDS_BOUNDED`); fork bombs forbidden. |
| `MAX_LAB_CPU_QUOTA_CORES` | `1.0` CPU | Maximum logical CPU quota on any M4 experiment container. |
| `MAX_CPU_WINDOW_SEC` | `3.0` s | Bounded CPU burst window; excludes multi-second/benchmark loads. |
| `MAX_EXPERIMENT_WALL_SEC` | `15` s | Outer container deadline enforced independently by `BoundedSubprocessRunner` + `docker kill`. |
| `MIN_HOST_AVAILABLE_MEMORY_MB` | `512` MiB | Preflight `/proc/meminfo` `MemAvailable` floor; aborts as `UNSUPPORTED` if headroom is lower. |
| `require_swap_disabled` | `True` | Every pressure container sets `--memory-swap == --memory` (`memory.swap.max=0`). |
| `require_network_none` | `True` | Resource pressure containers run `--network none` with no host mounts (`--read-only`). |
| `forbid_privileged` | `True` | Privileged execution rejected at contract, adapter, and safety-gate layers. |

---

## 2. Fail-Closed Enforcement & Calibration Rule

- `validate_resource_experiment_safety(...)` runs inside `_build_safe_resource_request()` **before** `create_workload()` is invoked and raises `ResourceSafetyViolationError` (mapped to `UNSUPPORTED` / `0` container launches) on any breach.
- Negative-control (`relaxed_negative_control`) calibration still obeys every ceiling (`<= 128 MiB`, `<= 32` PIDs, `<= 1.0` CPU, `--network none`, `--read-only`, `--memory-swap == --memory`).
- Contracts declaring strict resource limits above safe testable headroom (`memory_max_mb > 76`, `pids_max > 20`, `cpu_quota_cores > 0.70`, or `swap_disabled: false`) fail closed as `UNSUPPORTED` rather than exceeding M4 safety limits.
