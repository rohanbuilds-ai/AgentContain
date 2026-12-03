# Final Scope & Differentiation Decision

**Date:** 2026-12-02  
**Context:** Reconciling Phase 0 against the source-level audit of `controlplaneio/sandbox-probe` (`89c0aaf3`), `controlplaneio/sandbox-probe-reports` (`7174ce06`), `KEP-539.2`, `vartiainen1/agent-sandbox` (`v0.3.1`), and `luojiyin1987/Agent-Sandbox-Runtime` (`521977c5`).

---

## 1. Confirmed Gaps vs. Already-Solved Territory

### Already Solved (Do NOT Rebuild)
- **Inside-sandbox host-path exposure enumeration** (`~/.ssh`, `~/.aws`, env secret names, Unix sockets, Windows named pipes, kernel mechanism detection): Solved by `controlplaneio/sandbox-probe`.
- **Host-parent decoy seeding & cross-agent-CLI exposure matrix** (`claude`, `codex`, `copilot`, `gemini`, `nono` profile attestation): Solved by `controlplaneio/sandbox-probe-reports`.
- **Standalone Linux/Docker/gVisor agent runtimes:** Solved by `OpenShell`, `OpenSandbox`, `E2B`, `srt`, `nono`, `vartiainen1/agent-sandbox`, and `luojiyin1987/Agent-Sandbox-Runtime`.
- **In-pod wire API standardization (`sandboxd`):** Covered by `kubernetes-sigs/agent-sandbox` KEP-539.2.

### Verified Remaining Gaps (Supported by Source Code)
1. **Policy-to-Execution Security Conformance for *Configured* Container/Sandbox Runtimes:** `sandbox-probe-reports` explicitly retired Docker/Podman/bwrap/gVisor generic comparisons (`ADR 0003:112-123`) due to host-parent nesting circularity; `KEP-539.2` checks API endpoints only; `Agent-Sandbox-Runtime`'s `internal/conformance/runtime.go` is internal to its Go interface and lacks destination network policies (`GUARANTEES.md:33`).
2. **Independent External (Host-Side) Evidence Collection:** `sandbox-probe` reports strictly from *inside* the sandbox and marks `EXTERNALHOSTCONNECTIVITY` solely from DNS resolution (`baseline.go:185`). No cross-runtime verifier validates actual host-side network sinks (HTTP/TCP/UDP/DNS), post-run host fixture integrity hashes, and post-exit process/cgroup/container absence.
3. **Resource Limit & Lifecycle Cleanup Enforcement Verification:** `sandbox-probe-reports/scripts/attest.mjs:276-278` & `docs/attestation-mapping.md:75` explicitly emit `NO_FINDING` for `memory_bytes` and `max_processes`. Neither `sandbox-probe` nor OpenSandbox benchmarks verify `memory.max`/swap=0, `pids.max`, CPU quota, timeout kill, and zero-orphan cleanup across runtimes.
4. **Fail-Closed Fault Injection & Negative-Control Calibration:** No portable verifier tests whether a runtime *fails closed* when a mandatory control (e.g., egress proxy, cgroup limit, invalid policy) fails or is deliberately relaxed, nor enforces a strict 5-verdict model (`PASS` / `FAIL` / `UNSUPPORTED` / `ERROR` / `INCONCLUSIVE`) preventing silent passes on missing evidence.
5. **Security + Performance Co-Measurement (`verify` + `bench`):** No tool ties security contract verdicts to startup latency and P50/P95 overhead on the exact same contract.

---

## 2. Evaluation of Alternatives (A–F)

| Criterion | A: Standalone Policy-to-Execution Security Conformance Framework (`AgentContain`) | B: Extension / Module for `sandbox-probe` | C: Upstream Contribution Only | D: Narrowly Focused Resource & Failure-Behavior Verifier Only | E: Reproducible Research Study Only | F: Discontinue |
|---|---|---|---|---|---|---|
| **1. Demonstrable user need** | **High** — Platform/security teams configuring Docker/gVisor/OpenShell need proof that declared FS, network, resource, cleanup, and fail-closed limits actually hold. | **Medium** — Useful for `nono`/CLI users, awkward for host-orchestrated Docker/gVisor checks. | **Medium** — Improves existing tools piecemeal, doesn't give a unified contract verifier. | **Medium** — Resource & fail-closed checks are needed, but teams need network/FS in the same verdict report. | **Medium** — Academic value, no CI-runnable tool for engineers. | **N/A** |
| **2. Evidence-supported differentiation** | **High** — Covers external host-sink evidence, resource ceilings, cleanup absence, fault injection, negative calibration, & `bench` explicitly absent in `sandbox-probe` (`attest.mjs:276`, `ADR 0003`). | **Low-Medium** — Constrained by `sandbox-probe`'s in-sandbox Go scanner model (`README.md:5`). | **Low-Medium** — Individual PRs only. | **High** — Zero overlap with `sandbox-probe`, though narrower scope. | **Medium-High** — Novel empirical dataset if backed by a harness. | **Low** (ignores verified gaps) |
| **3. Existing implementation overlap** | **Low** (when explicitly excluding `sandbox-probe`'s host-credential catalogue & agent-CLI matrix). | **High** — Forces host orchestration into an in-sandbox tool split in `CONTRIBUTING.md:56-66`. | **Low** | **Very Low** | **Low** | **N/A** |
| **4. Practical usefulness** | **High** — Single CLI (`verify` + `bench`) for CI gates & runtime audits. | **Medium** — Dependent on `sandbox-probe` release cadence & Go architecture. | **Medium-High** for specific upstream users. | **Medium** — Requires pairing with another tool for network/FS checks. | **Low-Medium** (static PDF/repo). | **None** |
| **5. Implementation complexity** | **Medium** — Clean Python CLI + 1 Docker adapter + local sink + 10-case matrix fits 50–80h if strictly scoped. | **High** — Requires Go + cross-repo coordination (`sandbox-probe` + `sandbox-probe-reports`) + violating `ADR 0003` boundary. | **Low-Medium** — Bounded by upstream review cycles. | **Low-Medium** — Smaller surface than A. | **Medium** — Needs harness anyway. | **Zero** |
| **6. Maintenance burden** | **Low** — Host-side verification suite, not a security-critical runtime TCB. | **Medium** — Tracks upstream `report.proto` & Go/Node split. | **Zero** post-merge. | **Low** | **Low** (static). | **Zero** |
| **7. Research potential** | **High** — Enables pre-registered differential studies across `runc`, `gVisor`, `bwrap`, `OpenShell`, `OpenSandbox`. | **Low-Medium** | **Low** | **Medium** | **High** | **None** |
| **8. External adoption potential** | **High** — Runtime-agnostic YAML contract + JSON/SARIF-ready verdicts usable without switching runtimes. | **Medium** — Tied to `sandbox-probe` adopters. | **High** within host repo, invisible as independent work. | **Medium** — Niche if lacking network/FS checks. | **Low** (citations only). | **None** |
| **9. Fit with existing portfolio** | **High** — Unifies `GuardRail` (eval harness), `agentic-api-security-proxy` (proxy/audit), `online-exam-sdn` (P95 bench), & `page-cache-tenant-harm` (cgroup empirics). | **Low-Medium** — Go/Node vs Python/FastAPI/Linux systems strength. | **Medium** | **Medium-High** | **High** | **None** |
| **10. Feasibility in 50–80h** | **High** — Starting with **1 runtime adapter (`Docker`) + 1 reference hardened configuration**, adding a 2nd (`gVisor runsc`) only after M3 passes. | **Low-Medium** — Architectural friction across two upstream Go/Node repos. | **Medium** — Review delays uncontrollable. | **High** | **High** | **N/A** |

---

## 3. Single Primary Recommendation: **Option A — Standalone Policy-to-Execution Security Conformance Framework (`AgentContain`)**

### Why Option A Wins and Why Alternatives Are Inferior
1. **Why NOT Option B (Extension for `sandbox-probe`):** `sandbox-probe` is intentionally a stateless Go scanner run *inside* a sandbox (`README.md:6`, `CONTRIBUTING.md:56-66`), and `sandbox-probe-reports` explicitly retired generic container runtimes (`ADR 0003:112-123`) because its methodology relies on host-$HOME decoy seeding. Host-side container orchestration, external mock network sinks, cgroup OOM/`pids.max` verification, post-exit orphan checks, and fault injection cannot be bolted onto `sandbox-probe` without breaking its core design.
2. **Why NOT Option C (Upstream Contributions Only):** Contributing a TCP dial fix to `sandbox-probe/pkg/tasks/baseline.go:185` is a great complementary PR, but upstream's scope excludes host-side lifecycle, resource-ceiling, and performance conformance.
3. **Why NOT Option D (Resource & Failure-Behavior Only):** Platform engineers verifying an agent sandbox contract need network bypass, FS write-protection, resource ceilings, cleanup, and fail-closed behavior evaluated in **one unified verdict report**; splitting resource checks away from network/FS checks forces users to stitch two frameworks together.
4. **Why NOT Option E (Research Study Only) or F (Discontinue):** Discontinuing ignores real, source-verified gaps; doing a study without a reusable CLI leaves engineers without a CI conformance tool. Option A delivers the reusable framework *first* and naturally enables Option E as follow-on research.

### Hard Anti-Overlap Rule for Option A
AgentContain **must NOT** duplicate `sandbox-probe`'s OS-wide sensitive-file enumeration (`~/.ssh`, `~/.aws`, browser cookies) or AI-CLI stub wrappers. Every check in AgentContain is **contract-driven, synthetic-fixture-based, and independently observed from the host side**.
