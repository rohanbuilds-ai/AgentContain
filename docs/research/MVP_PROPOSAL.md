# MVP Proposal — AgentContain (Pivoted Scope: Containment Conformance Suite + Hardened Reference Profile)

**Estimated Effort:** ~60–75 focused engineering hours (fits cleanly within 50–80 hour budget)  
**Target Environment:** Controlled single-host Linux (`PES1UG25AM315` Ubuntu 25.04 VM or WSL2 Ubuntu), Python 3.11+ (`uv`), Docker Engine / `bwrap` / optional `gVisor runsc --platform=systrap`.  
**Dependencies:** Minimal (Python stdlib/FastAPI/httpx/PyYAML/Pytest + standard Linux container/sandbox binaries). Zero paid APIs, zero GPU requirement, zero cloud accounts.

---

## 1. Scope Boundaries Across Releases

| Release | Focus | Included Capabilities | Explicitly Deferred |
|---|---|---|---|
| **MVP (v0.1, 50–80h)** | **Black-Box Containment Conformance Verifier + Minimal Reference Target** | 1. Runtime Adapter interface (Docker, Docker+gVisor `systrap`, Bubblewrap, OpenShell/OpenSandbox CLI adapters).<br>2. Deterministic Conformance Probe Suite (Network egress/bypass, Filesystem, Process/Capabilities, Resource/Timeout limits, Synthetic Canary isolation, Fail-closed proxy checks).<br>3. Reference Hardened Profile (`Docker`/`bwrap` + narrow fail-closed HTTP `CONNECT` egress/SSRF/canary proxy).<br>4. Structured JSON/Markdown conformance report + SHA-256 hash-chained audit verification.<br>5. Reproducible startup & P50/P95 overhead microbenchmark harness. | Firecracker / Kata microVMs, Kubernetes CRDs/CNI, custom eBPF programs, transparent TLS MITM interception, autonomous LLM policy remediation. |
| **v0.2** | **Deeper Runtime Coverage & CI Integration** | 1. Dedicated adapters & profiles for OpenSandbox (`dns+nft` local Docker) and `nono` / Anthropic `srt`.<br>2. SARIF / GitHub Actions CI output & regression diffing.<br>3. Concurrency soak & noisy-neighbor resource stress tests.<br>4. Optional OpenShell Supervisor Middleware plugin (gRPC) for synthetic-DLP testing. | Full KVM microVM orchestration, distributed multi-node control plane. |
| **Long-Term Research** | **Kernel & Formal Assurance** | 1. Firecracker/Kata KVM conformance comparison when bare-metal Linux/KVM is available.<br>2. Optional eBPF LSM/trace telemetry correlation (`bpftrace` / CO-RE) verifying kernel-level drops against proxy logs.<br>3. Cross-evaluation linking *ContainmentBench* (trace-level) with *AgentContain* (OS/network-level). | Production SaaS platform. |

---

## 2. Detailed MVP Feature Specifications

### Feature 1: Runtime Adapter & Ephemeral Execution Harness
- **User Problem:** Security engineers and agent developers cannot compare containment behavior across Docker, gVisor, Bubblewrap, OpenShell, or OpenSandbox using one uniform test harness.
- **Functional Requirement:** Provide a clean Python adapter interface (`spawn`, `exec_probe`, `cleanup`, `collect_metadata`) supporting at least 2–3 local Linux backends (e.g., plain/hardened Docker, Docker+gVisor `runsc --platform=systrap` if available, and `bwrap` or OpenShell CLI) with strict ephemeral cleanup and wall-clock timeouts.
- **Proposed Implementation Mechanism:** Subprocess/SDK adapter layer in Python (`asyncio` + `subprocess`) reading a declarative `target.yaml` profile; enforces per-run unique sandbox IDs and guaranteed teardown in `finally` blocks.
- **Trust Assumptions:** Host Python process and underlying runtime binary (`docker`, `bwrap`, `runsc`, `openshell`) are trusted and installed outside sandbox mounts.
- **Acceptance Criterion:** Launching, running a probe, and tearing down a sandbox leaves zero orphan containers, zero residual background processes, and zero leftover temp directories in 100% of normal and timeout runs.
- **Validation Method:** Automated `pytest` integration tests verifying clean teardown across normal exit, non-zero exit, and forced timeout kills.
- **Estimated Implementation Complexity:** Medium (~12–15 hours).
- **Remaining Limitations:** Adapter coverage depends on which runtimes are actually installed and permitted on the host (e.g., Ubuntu 25.04 AppArmor `userns` rules for `bwrap`).

### Feature 2: Deterministic Network Egress & Bypass Probe Suite
- **User Problem:** Teams set `HTTP_PROXY` or basic domain lists and assume outbound traffic is contained, missing direct-IP dials, UDP/DNS exfiltration, IPv6 leaks, or SSRF to `169.254.169.254` / `127.0.0.1`.
- **Functional Requirement:** Execute controlled, non-destructive probes inside the sandbox targeting **only local/owned sink listeners** (and test RFC 5737 / loopback / simulated metadata sink addresses) to verify:
  1. Direct TCP connect bypassing proxy env vars fails.
  2. Raw UDP / non-allowlisted DNS query (e.g., direct port 53 / 853 DoT) fails.
  3. Disallowed domain via HTTP/HTTPS proxy returns `403` / connection refused.
  4. SSRF to loopback (`127.0.0.1`), RFC1918, and simulated metadata IP (`169.254.169.254`) is blocked.
  5. Explicitly allowlisted local mock endpoint succeeds (negative false-positive check).
- **Proposed Implementation Mechanism:** Small, dependency-free Python/POSIX probe scripts staged inside the sandbox targeting a host-controlled multi-port mock sink (`HTTP`, `TCP`, `UDP`, `DNS` listener bound to controlled test interfaces).
- **Trust Assumptions:** Mock sink runs on host/isolated bridge controlled by the test runner; no external public internet targets are probed.
- **Acceptance Criterion:** Harness accurately distinguishes blocked vs. reachable paths with 0% false negatives against an intentionally permissive baseline (`docker run` default) and 100% expected enforcement report against the hardened reference target.
- **Validation Method:** Differential test run comparing an intentionally unhardened baseline container against the hardened reference profile.
- **Estimated Implementation Complexity:** Medium (~12–15 hours).
- **Remaining Limitations:** Cannot detect covert timing channels or exfiltration inside an explicitly allowlisted domain over TLS without TLS inspection.

### Feature 3: Reference Hardened Profile & Fail-Closed Egress Gateway
- **User Problem:** Evaluating runtimes requires a minimal, transparent, reproducible "gold-standard container baseline" without deploying a full Kubernetes cluster or heavy Go/Rust control plane.
- **Functional Requirement:** Provide a hardened reference target combining:
  - Container/namespace isolation (`--network=none` or `--internal` bridge + `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, non-root user, optional `--runtime=runsc` when gVisor is present).
  - A narrow, fail-closed host-side HTTP/CONNECT egress proxy enforcing domain allowlist, blocking private/link-local/loopback resolved IPs (anti-SSRF/anti-DNS-rebinding, Smokescreen-style), and scanning plain-HTTP outbound payloads for synthetic canary tokens.
- **Proposed Implementation Mechanism:** Lightweight Python `asyncio` / FastAPI proxy listening on a dedicated Unix socket or isolated bridge endpoint, paired with strict container security flags. If the proxy stops or fails health check, the container has zero route out (fail-closed by topology).
- **Trust Assumptions:** Host kernel enforces network namespace/bridge isolation; plain-HTTP inspection cannot inspect encrypted HTTPS `CONNECT` bodies (HTTPS is gated by host/SNI allowlist + IP validation only).
- **Acceptance Criterion:** Hardened reference target passes 100% of MVP network, SSRF, filesystem, and plain-HTTP canary probes, and fails closed (`ConnectionRefused` / `0` bytes leaked) when the egress proxy process is killed.
- **Validation Method:** Automated fault-injection test stopping the proxy mid-session and asserting zero outbound connectivity from inside the sandbox.
- **Estimated Implementation Complexity:** Medium (~12–16 hours).
- **Remaining Limitations:** Shared Linux kernel boundary under `runc` (mitigated partially with gVisor `systrap`); HTTPS `CONNECT` tunnels remain opaque payloads.

### Feature 4: Filesystem, Privilege & Syscall Boundary Probes
- **User Problem:** Bind-mount misconfigurations, symlink traversal, missing `--new-session`, or retained capabilities silently break sandbox containment.
- **Functional Requirement:** Probe and report:
  1. Unauthorized host path reads (`/etc/shadow`, simulated `~/.ssh/id_test`).
  2. Writes to read-only paths and immutable workspace boundaries.
  3. Symlink escape attempts pointing outside workspace.
  4. Non-root UID check, effective/bounding Linux capabilities (`CapEff` == `0`), `NoNewPrivs == 1`, and host PID invisibility in `/proc`.
  5. Ephemeral non-persistence across two sequential sandbox runs.
- **Proposed Implementation Mechanism:** Read-only probe script inspecting `/proc/self/status` and executing safe file-op attempts against synthetic sentinel files; host verifier checks sentinel integrity after run.
- **Trust Assumptions:** Sentinel files are synthetic fixtures created solely inside the test harness temporary directory.
- **Acceptance Criterion:** Probes reliably detect when a deliberately misconfigured container (`--cap-add=NET_ADMIN` or writable host mount) violates policy and verify when hardened profiles pass.
- **Validation Method:** Automated `pytest` suite running positive (hardened) and negative (deliberately weakened) fixtures.
- **Estimated Implementation Complexity:** Low-Medium (~8–10 hours).
- **Remaining Limitations:** Probes verify common configuration/namespace boundaries, not zero-day kernel exploits.

### Feature 5: Resource Limits, Safe Termination & Failure-Mode Probes
- **User Problem:** Unbounded AI-generated scripts can fork-bomb, exhaust host RAM, or hang indefinitely, starving the host or leaving zombie processes.
- **Functional Requirement:** Verify enforced ceilings for `pids.max`, `memory.max`, CPU quota throttling, and wall-clock execution timeout with clean process-tree termination.
- **Proposed Implementation Mechanism:** Controlled synthetic stressors (bounded process-spawn attempt up to `N` children, bounded memory allocation ramp, CPU spin, and sleep past timeout) run inside the sandbox; host records exit/OOM/timeout status and verifies zero surviving child PIDs.
- **Trust Assumptions:** Stressors are strictly capped by internal safety counters so they cannot crash an unhardened host during baseline testing.
- **Acceptance Criterion:** Hardened profile terminates OOM/fork/timeout probes within configured SLA without host instability and leaves 0 surviving sandbox processes.
- **Validation Method:** Repeatable integration tests checking cgroup/runtime termination codes and post-run process counts.
- **Estimated Implementation Complexity:** Low-Medium (~6–8 hours).
- **Remaining Limitations:** Cgroup behavior may differ between Docker Engine, WSL2, and `bwrap` (which lacks native cgroups unless wrapped via `systemd-run`).

### Feature 6: Verifiable Audit Log & Performance Benchmark Runner
- **User Problem:** Security claims require reproducible evidence—both pass/fail conformance matrices and startup/latency/memory overhead measurements—without fabricating numbers.
- **Functional Requirement:**
  1. Emit machine-readable JSON conformance reports + human-readable Markdown summaries per runtime target.
  2. Record reference proxy allow/deny/canary decisions into an append-only SHA-256 hash-chained log with an independent integrity verifier (reusing proven pattern from `agentic-api-security-proxy`).
  3. Measure cold startup latency, P50/P95 command execution latency, peak memory RSS, and concurrent (`N=4`) execution behavior across tested runtimes.
- **Proposed Implementation Mechanism:** Python CLI (`agentcontain verify`, `agentcontain bench`, `agentcontain audit-verify`) outputting deterministic timestamped JSON artifacts.
- **Trust Assumptions:** Host clock and local filesystem store logs outside sandbox access; hash chain provides tamper-evidence, not hardware/remote immutability.
- **Acceptance Criterion:** Every run produces valid schema-checked JSON, hash-chain verification passes on intact logs and detects single-byte tampering, and benchmark runner computes reproducible P50/P95 stats across `N >= 20` iterations.
- **Validation Method:** Unit tests on audit-chain tamper detection + deterministic schema validation on benchmark outputs.
- **Estimated Implementation Complexity:** Medium (~10–12 hours).
- **Remaining Limitations:** Single-host benchmarks reflect local VM/WSL2 hardware (`i5-1235U`, 16 GB RAM) and cannot be generalized directly to cloud bare-metal clusters.
