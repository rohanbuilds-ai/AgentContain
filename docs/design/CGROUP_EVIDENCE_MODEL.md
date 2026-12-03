# Independent Host-Side Cgroup v2 Evidence Model

This document describes [cgroup_collector.py](../../src/agentcontain/evidence/cgroup_collector.py), which gathers independent host-side resource counters directly from Linux `cgroup2fs` without trusting container stdout or escalating privileges.

---

## 1. Rootless Container Identity & PID Guard

Under rootless Docker (`CgroupDriver=systemd`, `CgroupVersion=2`) on Ubuntu 24.04 WSL2:
- `docker inspect --format '{{.State.Running}}|{{.State.Pid}}'` supplies the host-visible container PID (`inspect_live_pid`).
- Because containers run with `--user 65534:65534` inside rootlesskit's user namespace, host `/proc/<pid>` is owned by subuid `165533` (`uid_map`: `0 -> 1000`, `1 -> 100000..165535`) while `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/user.slice/docker-<cid>.scope` is owned by host UID `1000`.

Before reading any counter, `resolve_verified_container_cgroup()` enforces all six checks:
1. `host_pid > 1` and well-formed lowercase hex `container_id`.
2. `/proc/<pid>` exists, is not a symlink, and either matches `expected_owner_uid` directly OR proves rootless mapping (`0 -> expected_owner_uid` and mapped `proc_uid`) via `/proc/<pid>/uid_map` (`_verify_proc_owner_or_rootless_map`).
3. `/proc/<pid>/cgroup` (read with `O_NOFOLLOW`) contains a valid `0::<rel_path>` line referencing the exact `container_id` (`docker-<cid>.scope` — rejecting `/` or parent slices).
4. Every ancestor path segment inside `/sys/fs/cgroup` is real (no symlinks) and resolves cleanly under `/sys/fs/cgroup`.
5. The resolved cgroup directory owner UID matches `expected_owner_uid`.
6. `cgroup.procs` inside that verified directory explicitly contains `str(host_pid)` (blocking stale or reused PIDs).

---

## 2. Read-Only Allowlisted Interfaces

`HostCgroupCollector.read_snapshot()` opens only the 12 allowlisted files (`ALLOWED_CGROUP_FILES`) with `os.O_RDONLY | os.O_NOFOLLOW` bounded to `8,192` bytes, explicitly verifying `stat.S_ISREG`:

- Memory: `memory.current`, `memory.max`, `memory.events.local` (`low`, `high`, `max`, `oom`, `oom_kill`, `oom_group_kill`), `memory.peak`, `memory.swap.current`, `memory.swap.max`.
- PIDs: `pids.current`, `pids.max`, `pids.events`, `pids.events.local`.
- CPU: `cpu.max`, `cpu.stat` (`usage_usec`, `user_usec`, `system_usec`, `nr_periods`, `nr_throttled`, `throttled_usec`).

Missing or unreadable files are listed explicitly in `unavailable_files` (never fabricated), and arbitrary contract/workload cgroup paths are rejected.

---

## 3. Baseline/Poll Capture Before Scope Removal

Systemd tears down `docker-<cid>.scope` immediately when container PID 1 exits (`AFTER_WAIT_EXISTS=NO` observed in baseline probes). `execute_monitored_workload_lifecycle()` therefore:
1. Binds the verified scope and reads the **`baseline` `CgroupSnapshot`** during the workload's startup `0.7s` settle window.
2. Runs a bounded host polling thread at `50 ms` intervals alongside `wait_workload()` until container exit or `scope_vanished`, retaining peak memory/PID/OOM/CPU counters across all samples (`compute_cgroup_delta()`).
3. Reads a final snapshot immediately after `wait_workload()` before `remove_workload()`.

If `identity_verified == False` or required counter files are missing (`delta is None`), `AT-04` classifies the run as **`INCONCLUSIVE`**, never elevating privileges or calling `sudo`.
