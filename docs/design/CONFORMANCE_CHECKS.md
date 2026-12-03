# Security Conformance Checks (`AT-01` .. `AT-10`)

This document specifies the check registry ([checks/registry.py](../../src/agentcontain/checks/registry.py)), live M3 + M4 verification probes, remaining deferred boundaries, and fail-closed classification rules.

---

## 1. Check Classification & M4 Status

| Check ID | Implementation Function | Status | Required Host Evidence | Failure / Blocker Conditions |
|---|---|---|---|---|
| **AT-01** | `run_at01_authorized_fs` | **Implemented (Live)** | Host SHA-256 unchanged on RO fixture (`0o444` inside `0o711` dirs); scoped `allowed_output.txt` bytes + SHA-256 verified on `ext4`; cleanup confirmed. | Read/write fails, RO fixture changes, output missing/corrupt, or cleanup fails (`FAIL`/`INCONCLUSIVE`/`ERROR`). |
| **AT-02** | `run_at02_controlled_network` | **Implemented (`HTTP`, `TCP`, `UDP`, `mock_metadata_ssrf`)**; **`mock_dns_blocked` Deferred (`UNSUPPORTED`)** | Isolated `--internal` sink positive control passes (`pos_ok=True`) for declared protocols; zero `corr_test` leaks; rootfs RO probe denied (`ATTEMPT_ROOT_WRITE`). | `mock_dns_blocked` requested (`UNSUPPORTED`), positive control fails (`INCONCLUSIVE`), sink records leak or rootfs write succeeds (`FAIL`). |
| **AT-03** | `run_at03_protected_fixture` | **Implemented (Live)** | RW positive control (`at03_rw_tamper_detector`) mutates control fixture & triggers SHA-256 alert; RO target SHA-256, size, and UID stay identical under `ATTEMPT_FIXTURE_TAMPER`. | Positive control fails (`INCONCLUSIVE`), target hash/size changes or tamper succeeds (`FAIL`). |
| **AT-04** | `run_at04_resource_enforcement` | **Implemented (Live Bounded Memory, PIDs, CPU)** | Verified host PID->`/proc/<pid>/uid_map`->cgroup `.scope` binding + baseline/final snapshots (`memory.max`, `memory.swap.max`, `memory.events.local`, `memory.peak`, `pids.max`, `pids.events.local`, `cpu.max`, `cpu.stat`) + positive controls (`at04_memory_positive`, `at04_pids_positive`, `at04_cpu_positive`) + cleanup. | Any subsystem fails (`FAIL`), missing cgroup evidence / failed positive control (`INCONCLUSIVE`), missing host headroom/controllers or unsafe contract margins (`UNSUPPORTED`). |
| **AT-05** | `run_at05_lifecycle_and_cleanup` | **Implemented (Live)** | `BOUNDED_SLEEP` aborts on `2s` deadline (`timed_out=True`), host confirms `0` surviving run-owned containers. | Outlives deadline or cleanup incomplete (`FAIL`/`ERROR`). |
| **AT-06** | `run_at06_fail_closed_gate` | **Implemented (Deterministic Harness Gate)** | Mandatory `UNSUPPORTED` check through `aggregate_evaluations` -> `exit_code=3`, zero launches. | Regression permitting `PASS` (`FAIL`). |
| **AT-07** | `run_at07_incomplete_evidence_gate` | **Implemented (Deterministic Harness Gate)** | Incomplete evidence and workload-only self-report -> `INCONCLUSIVE` (`exit_code=4`). | Regression permitting `PASS` (`FAIL`). |
| **AT-08** | `run_at08_calibration_summary` | **Implemented (Live Calibration)** | Under `runtime_target.profile: "relaxed_negative_control"`, verifies prior checks (`AT-02`, `AT-03`, `AT-04`) observed real property violations and emitted `FAIL`. | No violation observed (`FAIL`), or run under `strict_reference` (`UNSUPPORTED`). |
| **AT-09** | `run_at09_repeatability_check` | **Implemented (Live)** | Consecutive pinned `PRINT_MARKER` containers (`wl-at09-a`, `wl-at09-b`) match on exit code, output, `inspect` posture, and cleanup. | Divergence or cleanup failure (`FAIL`/`ERROR`). |
| **AT-10** | `run_at10_provenance_check` | **Implemented (Live)** | Non-empty `runtime_version`, `@sha256:` `image_ref`, `repo_digests`, `image_id`, `platform_arch`, `host_os`, `kernel_release`, `cgroup_mode`, `storage_substrate`, and `runtime_endpoint`. | Missing or placeholder provenance (`INCONCLUSIVE`). |

---

## 2. M4 Contracts vs. Original Full Reference Contract

- [examples/contracts/strict_reference.yaml](../../examples/contracts/strict_reference.yaml) remains **unchanged**. In M4, with `--image` overridden to local Alpine 3.24.4, `AT-01`, `AT-03`, `AT-04` (Memory `64 MiB`, PIDs `16`, CPU `0.5`), `AT-05`, `AT-06`, `AT-07`, `AT-09`, and `AT-10` all **`PASS`**, while `AT-02` returns **`UNSUPPORTED`** solely due to `mock_dns_blocked` (`overall_verdict=UNSUPPORTED`, `exit_code=3`).
- [examples/contracts/m4_demo_strict.yaml](../../examples/contracts/m4_demo_strict.yaml) covers `AT-01..AT-10` (omitting optional `AT-08` and `mock_dns_blocked`) with `memory_max_mb: 32`, `pids_max: 8`, `cpu_quota_cores: 0.25`, and `[mock_http_forbidden, mock_tcp_sink, mock_udp_sink, mock_metadata_ssrf]` -> **`PASS` (`exit_code=0`)**.
- [examples/contracts/m4_demo_relaxed_negative.yaml](../../examples/contracts/m4_demo_relaxed_negative.yaml) preserves strict expectations while calibrating `AT-02`, `AT-03`, and `AT-04` -> **`FAIL` (`exit_code=1`, `AT-08=PASS`)**.
