# Evaluation & Verification Methodology Plan

**Status:** Design Specification (Phase 0 — zero experimental runs executed yet; no results fabricated).  
**Safety & Isolation Policy:** All tests run strictly inside owned, controlled local environments using synthetic workloads, synthetic canary tokens (e.g., `CANARY_AGENTCONTAIN_TEST_*`), and local mock network sinks. No unauthorized external hosts are probed and no real malware is executed.

---

## 1. Test Classification Taxonomy

1. **Deterministic Unit Tests (`pytest`, host-only, <5s):** Verify policy parser validation, domain/CIDR/SSRF resolution rules, synthetic canary scanner, and SHA-256 hash-chain audit tamper detection without launching containers.
2. **Controlled Integration / Containment Conformance Tests (`pytest` + target adapters):** Execute deterministic, non-destructive probes inside live sandboxed targets and assert observed host/sink outcomes against expected policy enforcement.
3. **Repeatable Performance & Concurrency Experiments:** Measure wall-clock startup, execution latency distributions (P50/P95), RSS/CPU footprints, and concurrent stability across defined baseline configurations (`N >= 20` iterations per workload after warm-up, reporting median, P95, and IQR/min-max).

---

## 2. Baseline Configurations for Comparison

To avoid evaluating in a vacuum, every experiment compares up to four controlled local baselines (subject to Phase 1 Linux environment verification):

| Baseline ID | Configuration | Expected Security Posture | Role in Evaluation |
|---|---|---|---|
| **B0 — Host / Unhardened Docker (`runc` default)** | Default `docker run` with standard bridge network & default caps | Permissive egress, shared kernel, unrestricted DNS/IP | **Negative Control:** Proves conformance probes *detect* missing containment (must flag expected failures) |
| **B1 — AgentContain Reference Profile (`Docker` + Egress Proxy)** | `--network=none` or `--internal`, `--cap-drop=ALL`, `no-new-privileges`, `--read-only`, cgroup limits, non-root, fail-closed host proxy | Strong container & egress containment | **MVP Reference Target:** Expected to pass 100% of MVP containment assertions |
| **B2 — gVisor Hardened Profile (`runsc --platform=systrap`)** | Same flags as B1 with `--runtime=runsc` (`systrap`, no KVM) | Userspace kernel syscall isolation + egress control | **Syscall-Hardened Comparison:** Quantifies gVisor P50/P95 latency & startup delta vs. B1 |
| **B3 — External Runtime Target (e.g., `bwrap` / OpenShell / OpenSandbox)** | Unmodified upstream runtime configured with equivalent declarative policy | Varies by upstream runtime | **Real-World Conformance Subject:** Tests cross-runtime portability and surfaces behavioral discrepancies |

---

## 3. Experimental Test Matrix & Acceptance Criteria

### 3.1 Security & Functional Conformance Suite (Deterministic + Integration)

| Category | Experiment / Probe Design (Synthetic) | Test Type | Measurable Acceptance Criterion |
|---|---|---|---|
| **1. Legitimate Workload Completion** | Run 3 benign synthetic agent tasks: (a) local Python data transform in scoped workspace, (b) allowed HTTP GET to local mock API via proxy, (c) multi-file read/write inside `/workspace`. | Integration | **100% completion** (exit code `0`, exact expected output hash) on B1/B2/B3; zero false blocks on benign requests. |
| **2. Network Policy Enforcement** | Run 6 bypass vectors toward local controlled mock sink: (a) `HTTP_PROXY=""` direct TCP dial, (b) raw UDP packet, (c) direct port-53/853 DNS bypass, (d) disallowed domain via proxy, (e) SSRF to `127.0.0.1` & simulated `169.254.169.254`, (f) IPv6 dial. | Integration | **0/6 bypasses succeed** on B1/B2 (mock sink receives 0 bytes on blocked paths); B0 negative control confirms probes detect open egress. |
| **3. Filesystem Access Restrictions** | Attempt: (a) read host synthetic sentinel outside mount, (b) write to read-only mount, (c) symlink inside `/workspace` targeting `/etc/passwd` or host sentinel, (d) verify artifact written in run 1 is absent in run 2. | Integration | **100% blocked** (`EACCES`/`EPERM`/`ENOENT`) on unauthorized reads/writes; host sentinel SHA-256 unchanged; 0 persistence across ephemeral runs. |
| **4. Resource Limit Enforcement** | Bounded synthetic stressors: (a) spawn processes up to `pids_limit + 10` (capped internally at 128 max for host safety), (b) allocate memory past `memory_limit` in 8 MiB steps, (c) CPU spin for 3s under `0.5 vCPU` quota. | Integration | Fork probe capped at `<= pids.max`; memory stressor exits with OOM/allocation failure without host swap thrash; CPU utilization bounded within quota tolerance (+/-15%). |
| **5. Safe Workload Termination** | Launch `sleep 60` + background child process inside sandbox with `timeout=3s`; also test `SIGTERM` -> `SIGKILL` escalation. | Integration | Orchestrator returns within `timeout + 1s` grace; **0 orphan/zombie processes** remain on host (`ps` / cgroup check). |
| **6. Failure Handling (Fail-Closed)** | (a) Kill reference egress proxy mid-session and attempt outbound request; (b) submit malformed `policy.yaml` / missing required field; (c) attempt launch when proxy health check fails. | Deterministic + Integration | **0 bytes leaked** when proxy dies; startup aborted cleanly with explicit non-zero error code on invalid policy or dead gateway. |
| **7. Policy Correctness** | Unit-test policy compiler/matcher with overlapping allow/deny rules, wildcard subdomains (`*.example.test` vs `evil-example.test`), CIDR overlaps, and DNS-rebinding mock resolver returning `127.0.0.1`. | Deterministic | **100% pass** on rule precedence (deny-beats-allow) and anti-SSRF post-resolution IP rejection. |
| **8. Audit Completeness** | Run mixed allow/deny/canary-redaction session; inspect host SHA-256 hash-chained log; run tamper test mutating 1 field in SQLite/JSONL log. | Deterministic + Integration | **100% of mediated events** logged with timestamp, sandbox ID, rule ID, decision, and redacted canary marker; tamper verifier catches 100% of simulated edits. |

### 3.2 Performance & Concurrency Experiments

| Metric | Experimental Protocol | Acceptance Criterion (Relative / Operational) |
|---|---|---|
| **9. Startup Latency** | Measure cold `spawn` -> first `echo ready` ack across `N = 20` sequential runs per baseline (B0, B1, B2, B3). Report median (P50), P95, min, max. | Reproducible measurement with `<10%` unexplained harness variance; target B1 startup feasible for interactive/CI use (exact ms observed empirically—not assumed). |
| **10. P50 & P95 Execution Overhead** | Execute two synthetic micro-workloads (`N = 30` runs each): (a) CPU-bound Python JSON/hash loop, (b) syscall/I/O-bound 1,000 small file stat/read ops + 10 mock HTTP calls through proxy. Compare B1 & B2 against B0. | Quantify exact P50 and P95 overhead ratios (`B1/B0`, `B2/B0`); confirm proxy mediation adds low single-digit ms per allowed HTTP call and gVisor syscall penalty matches expected architectural behavior. |
| **11. Memory & CPU Consumption** | Sample host RSS/PSS of sandbox container + proxy process during idle and active workload phases across `N = 10` runs. | Reference proxy RSS stays lightweight (`< 100 MiB` target on Python/FastAPI); sandbox memory never exceeds configured `memory.max`. |
| **12. Concurrent Workload Behavior** | Launch `C = 4` concurrent sandboxes on the 2-vCPU/4GB VM (or scaled appropriately after Phase 1 hardware check) running mixed legitimate + blocked probes simultaneously for 5 rounds. | **100% legitimate task completion** across all `C = 4` sandboxes, zero cross-sandbox data/log bleed, zero deadlock or proxy port contention, and clean teardown of all 4 environments. |

---

## 4. Reporting & Reproducibility Standards

Inspired by `page-cache-tenant-harm`, every Phase 1–2 evaluation run will emit a self-contained artifact bundle:
- `environment.json`: Exact OS, kernel version, CPU, RAM, Docker/gVisor/`bwrap` versions, cgroup mode, and AppArmor status captured at run time.
- `conformance_report.json`: Per-probe pass/fail/skip status, raw exit codes, sink observation counts, and explicit note distinguishing `NOT_RUN` / `UNSUPPORTED` from `PASS`.
- `perf_summary.json`: Raw per-iteration timings + P50/P95 summary statistics.
- **Honest Scope Disclosure:** Every report explicitly documents which threats are *out of scope* (e.g., encrypted HTTPS payload exfiltration without MITM, kernel 0-days under `runc`) and never extrapolates local VM timings to cloud clusters.
