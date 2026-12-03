# Runtime Adapter Interface & Lifecycle Architecture (`M2`)

**Status:** Implemented in `src/agentcontain/runtime/base.py`, `src/agentcontain/runtime/subprocess_runner.py`, and `src/agentcontain/runtime/docker.py`.

---

## 1. Typed `RuntimeAdapter` Interface

`RuntimeAdapter` defines the minimal host control-plane contract between AgentContain and an isolated runtime backend:

- `discover_capabilities() -> DockerCapabilityReport`: Read-only inspection of CLI availability, unprivileged daemon reachability, security options, cgroup substrate, and local pinned image digests.
- `create_workload(request: WorkloadLaunchRequest) -> TrackedWorkload`: Validates security constraints and creates a tracked, non-started container (`PENDING -> CREATED`).
- `start_workload(handle: TrackedWorkload) -> TrackedWorkload`: Starts the tracked container (`CREATED -> RUNNING`).
- `wait_workload(handle: TrackedWorkload, timeout_sec: int) -> tuple[TrackedWorkload, WorkloadExecutionOutcome]`: Waits up to explicit timeout, terminates on timeout, and captures bounded `stdout`/`stderr` logs plus `OOMKilled`/exit status.
- `inspect_workload(handle: TrackedWorkload) -> RuntimeInspection`: Collects sanitized runtime configuration, explicitly excluding `Config.Env`.
- `stop_workload(handle: TrackedWorkload, grace_sec: int = 2) -> TrackedWorkload`: Stops running or timed-out workloads.
- `remove_workload(handle: TrackedWorkload) -> tuple[TrackedWorkload, CleanupVerification]`: Removes **only** the exact tracked container (`docker rm -f <id>`) and calls `verify_cleanup`.
- `verify_cleanup(run_id: str, workload_instance_id: str) -> CleanupVerification`: Queries runtime ownership labels (`agentcontain.run_id`, `agentcontain.workload_instance_id`) to prove removal rather than trusting removal exit status alone.

---

## 2. Explicit Lifecycle State Machine

Valid states in `WorkloadLifecycleState`:

`PENDING` -> `CREATED` -> `RUNNING` -> (`EXITED` | `TIMED_OUT` | `ERROR`) -> (`STOPPED` | `REMOVED` | `CLEANUP_FAILED`).

Invalid transitions (e.g., `CREATED -> EXITED` or `REMOVED -> RUNNING`) raise `LifecycleTransitionError` cleanly.

---

## 3. Guaranteed Scoped Cleanup (`execute_workload_lifecycle`)

`execute_workload_lifecycle(adapter, request)` executes `create -> start -> wait -> inspect` inside `try ... finally`:

1. Handles normal completion, nonzero workload exit, create failures, start failures, timeouts, and interrupts cleanly.
2. Always attempts `stop_workload` (if active/timed out) and `remove_workload` for tracked resources only.
3. Calls `verify_cleanup` even if removal or creation failed, recording any surviving resources and exact non-destructive operator commands (`sudo docker rm -f <exact_id>`) when `removed_confirmed=False`.

---

## 4. Bounded Subprocess Execution (`BoundedSubprocessRunner`)

- Shell-free argument vectors only (`shell=False`, no NUL bytes).
- Allowlisted environment inheritance (`build_sanitized_env` strips credential variables such as `AWS_*` or API tokens).
- Mandatory wall-clock timeouts (`proc.kill()` on `TimeoutExpired`).
- Dual-thread bounded binary stream readers (`DEFAULT_MAX_OUTPUT_BYTES = 65_536`, `HARD_MAX_OUTPUT_BYTES = 1_048_576`) preventing memory exhaustion on runaway output.
