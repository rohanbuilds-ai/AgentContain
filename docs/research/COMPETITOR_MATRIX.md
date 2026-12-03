# Competitor Matrix & Strategic Alternatives Evaluation

**Date Examined:** 2026-12-02

---

## 1. Side-by-Side Prior-Art Comparison Matrix

| Project | Version / Commit | License | Primary Isolation Boundary | Network Egress Control | Credential Isolation | Resource Limits | Host / HW Requirements | Key Confirmed Gap / Limitation |
|---|---|---|---|---|---|---|---|---|
| **NVIDIA / CNCF OpenShell** | `v0.1.11` (`9972314fa893`) | `Apache-2.0` | Landlock ABI>=3 + seccomp-unotif inside Docker/Podman/K8s/`libkrun` | Outer fence + supervisor CONNECT proxy (binary-attributed) | Yes (placeholder injection by supervisor) | Via Docker/Podman/K8s | Linux >= 6.2 or Docker>=28 / K8s 1.33 / KVM | Heavy stack; `prover` verifies policy syntax/semantics, not live runtime enforcement; Windows MXC not prod-qualified |
| **OpenSandbox (AAIF)** | `release-1.3.0` (`9035c72a0f37`) | `Apache-2.0` | Docker, Kata, PeerPods, or Firecracker+OverlayBD | `dns+nft` sidecar + `reachable.ports.cap` + MITM | Yes (Credential Vault via mitmproxy) | Via Docker / K8s / Firecracker | Docker or K8s+KVM (for Fast Sandbox) | `egress` incompatible with gVisor; HTTP/2 denied on bound MITM; `opensandbox-bench` tests perf, not security conformance |
| **E2B Runtime** | `2026.30` | `Apache-2.0` | Firecracker microVM (KVM) | Per-sandbox `nftables` + SNI/Host allow/deny | Workload identity + metadata-only secrets | VM vCPU/RAM/disk + virtio rate limit | Linux + `/dev/kvm` + PG/Redis/ClickHouse | Requires KVM (blocked in non-nested VirtualBox VM); heavy infra footprint |
| **K8s Agent Sandbox** | `v1.0.12` (`8da263925cb8`) | `Apache-2.0` | Delegates via `RuntimeClass` (gVisor/Kata) | Delegates to K8s `NetworkPolicy` / CNI | Not built-in | K8s Pod limits | K8s >= 1.25 (1.29+ rec.) | Orchestrator only; standard container risk if cluster lacks gVisor/Kata or strict CNI |
| **MS Agent Governance Toolkit** | `v4.1.0` (`fcb9590f729f`) | `MIT` | App-layer middleware (`agent-control-spec`) | None (app-layer tool governance only) | App-layer / DID mesh | Tool-call / budget ceilings | Python 3.11+ / TS / .NET | Explicitly not OS/kernel isolation; no lower-layer containment verification |
| **Anthropic `srt`** | `main` (`2026-12-02`) | `Apache-2.0` | `bwrap` + `apply-seccomp` (Linux), Seatbelt (macOS), WFP (Win) | `unshare-net` + Unix socket `socat` -> HTTP/SOCKS5 proxy | Basic masking / none built-in | None built-in | Linux (`bwrap`, `rg`, `socat`) / macOS / Win | Linux uses `HTTP_PROXY` env vars; no built-in Linux violation log; 9k `bwrap` arg cap; no cgroup limits |
| **Nono** | `main` (`2026-12-02`) | `Apache-2.0` | Landlock (Linux) / Seatbelt (macOS) | L7 domain + HTTP method/path proxy | Yes (phantom token injection) | Not built-in (relies on infra) | Linux / macOS / WSL2 | Pre-1.0; lacks built-in cgroup/PID isolation on its own |
| **Daytona** | `v0.190.0` | Archived (`none` on GH) | OCI/Docker / microVM | Network limits (archived) | N/A | vCPU/RAM/disk | Archived June 2026 | Core moved private; unmaintained public repo |
| **gVisor (`runsc`)** | `release-20261130.0` | `Apache-2.0` | Userspace Go kernel (Sentry + Gofer) | Netstack (no `nftables` inside) | None (primitive) | Via Docker/OCI cgroups | Linux 5.6+ (`systrap` needs **no KVM**) | 10–30%+ I/O/syscall overhead; partial syscall surface |
| **Bubblewrap / NsJail** | `v0.13.1` / `3.6` | `LGPL-2.1` / `Apache-2.0` | Linux namespaces + seccomp (`bwrap` / Kafel) | `--unshare-net` (`lo` only) / `pasta` | None (primitive) | NsJail: cgroups+rlimits; `bwrap`: none | Linux (`userns`; Ubuntu 24.04+ AppArmor caveat) | Low-level building blocks; easy to misconfigure (`TIOCSTI`, symlinks, proxy bypass) |

---

## 2. Objective Evaluation of Project Alternatives (A–F)

To avoid building a redundant tutorial wrapper, six architectural directions were evaluated against 10 engineering and career-impact criteria.

### Candidate Options
- **Option A:** Build a standalone lightweight agent runtime (e.g., new CLI + container/bwrap sandbox engine).
- **Option B:** Build an **independent security evaluation and containment conformance-testing toolkit** for existing agent runtimes (Docker, gVisor, Bubblewrap/`srt`, OpenShell, OpenSandbox, Nono).
- **Option C:** Build an extension or plugin for an established runtime such as OpenShell (e.g., gRPC Supervisor Middleware for synthetic-DLP inspection).
- **Option D:** Build a narrowly scoped agent egress policy and observability component (standalone fail-closed proxy + hash-chained telemetry).
- **Option E:** Contribute missing functionality directly to an existing open-source project (`openshell`, `OpenSandbox`, `srt`) instead of creating a new repository.
- **Option F:** Combine existing components (e.g., Docker/`gVisor systrap`/`bwrap` + narrow fail-closed egress/DLP proxy + verification harness) into a reproducible developer workflow.

### Comparative Evaluation Matrix

Ratings use an explicit 3-tier ordinal scale (**High / Medium / Low**) backed by observed evidence rather than arbitrary decimal scores:

| Criterion | A: Standalone Runtime | B: Independent Conformance & Eval Suite | C: OpenShell Plugin / Middleware | D: Narrow Egress & Observability Proxy | E: Direct Upstream PRs Only | F: Reproducible Hardened Workflow + Suite |
|---|---|---|---|---|---|---|
| **1. Real-world usefulness** | **Low** — Duplicates OpenShell, OpenSandbox, `srt`, Nono | **High** — Platform/security teams lack a black-box verifier across runtimes | **Medium** — Useful only to OpenShell adopters | **Medium** — Useful if embeddable, overlaps OpenSandbox `egress` / Smokescreen | **High** — Helps existing users immediately | **High** — Gives solo devs/labs a ready hardened baseline + verifier |
| **2. Evidence of unmet requirement** | **Low** — Market saturated with Apache-2.0 runtimes | **High** — `WINDOWS.md`, OpenSandbox AC6 bug, `srt` caveats, & research show *enforcement verification* gap | **Medium** — OpenShell already has example content-guard middleware | **Medium** — OpenSandbox `egress` & Smokescreen already exist | **Medium** — Fixes isolated bugs, doesn't standardize cross-runtime verification | **Medium-High** — Useful if anchored around verifiable conformance |
| **3. Technical depth** | **Medium** — In 50–80h, only shallow wrapper possible | **High** — Exercises netns, DNS/DoT/DoH, symlinks, seccomp, cgroups, OOM, audit integrity | **Medium** — Constrained to gRPC middleware contract | **Medium-High** — Proxy state machine, SSRF, DNS-rebinding, synthetic DLP | **Medium** — Varies by accepted PR scope | **High** — Combines OS/container hardening, proxy, and verification |
| **4. Originality** | **Low** — "Me too" sandbox | **High** — First black-box *infrastructure containment* conformance suite (distinct from LLM-layer AgentDojo/SandboxEscapeBench) | **Medium** | **Low-Medium** — Extends developer's own `agentic-api-security-proxy` | **Low** (no standalone artifact) | **Medium-High** (if Option B is core & F is reference target) |
| **5. Security correctness** | **Low** — High risk of subtle escape bugs (`TIOCSTI`, DNS rebinding, symlinks) | **High** — Tests for failure modes without claiming to *be* a new TCB | **High** — Leverages OpenShell TCB | **Medium** — Safe only when paired with forced netns routing | **High** — Reviewed by upstream maintainers | **High** — Relies strictly on gVisor/Docker/bwrap + fail-closed proxy |
| **6. Feasibility (50–80 hrs, 1 dev)** | **Low** — Lifecycle + isolation + proxy + SDKs > 80h | **High** — Modular probe suite + CLI + JSON/SARIF report fits cleanly in 50–80h | **High** — Narrow gRPC service in Python/Rust | **High** — Fits cleanly in 50h | **Medium** — Blocked by upstream review latency | **High** (if kept strictly to 1 reference Docker/gVisor+proxy profile) |
| **7. Hardware compatibility (16GB, no KVM)** | **Low-Medium** — Can't compete with Firecracker runtimes without KVM | **High** — Probes Docker, `bwrap`, `gVisor systrap`, OpenShell Docker driver with zero KVM/GPU | **Medium** — Needs Docker>=28 + Linux>=6.2 | **High** — Runs anywhere Python/Docker runs | **Medium** | **High** — Docker + gVisor `systrap` + proxy needs no KVM |
| **8. Maintenance burden** | **High** — Security-critical TCB requires constant CVE patching | **Low** — Non-privileged probe suite; adding new probes is additive | **Medium** — Breaks when OpenShell gRPC evolves | **Low-Medium** | **Zero** | **Medium** — Small compose/profile + verifier |
| **9. Open-source adoption potential** | **Low** — Hard to win trust over CNCF/AAIF/Anthropic | **High** — Runtime maintainers & evaluators can run it in CI without switching runtimes | **Low-Medium** — Niche to OpenShell | **Medium** | **N/A** (upstream repo) | **High** (when positioned as Conformance Suite + Reference Profile) |
| **10. Internship / portfolio relevance** | **Low-Medium** — Risks looking like a tutorial wrapper | **High** — Directly mirrors `page-cache-tenant-harm` & `GuardRail` rigor; strong security-infra signal | **Medium-High** — Shows OpenShell/CNCF ecosystem depth | **Medium** — Closely overlaps `agentic-api-security-proxy` | **High** (especially *alongside* B!) | **High** — Demonstrates both builder + breaker/verifier skills |

---

## 3. Ranking & Strategic Conclusion

1. **Rank #1 — Option B (Independent Containment Conformance & Verification Suite), paired with Option F's Reference Hardened Target (1 baseline Docker/gVisor + egress-proxy profile) and Option E (upstream PRs for any confirmed gaps discovered).**
   - *Why:* Every major agent runtime (`OpenShell`, `OpenSandbox`, `E2B`, `srt`, `nono`, `K8s Agent Sandbox`) claims containment guarantees, yet **no standard, runtime-agnostic, black-box conformance harness verifies OS/network/filesystem/resource/credential enforcement outcomes**.
   - *Differentiation:* Complements LLM-layer benchmarks (*ContainmentBench*, *AgentDojo*, *GuardRail*) and LLM-CTF benchmarks (*SANDBOXESCAPEBENCH*) by testing **deterministic infrastructure containment invariants** regardless of which model or framework runs inside.
2. **Rank #2 — Option F alone** (Reproducible hardened workflow combining `bwrap`/Docker+gVisor+egress proxy). Strong engineering exercise, but weaker differentiation unless its primary contribution is the *verifiable conformance standard*.
3. **Rank #3 — Option C** (OpenShell Supervisor Middleware) or **Option D** (Egress/DLP Proxy). Overlaps developer's existing `agentic-api-security-proxy` unless tightly scoped as a plugin.
4. **Rank #4 — Option E alone** (Upstream PRs only). High impact, best executed *as an output* of running Option B against OpenShell/OpenSandbox/`srt`.
5. **Rank #5 (Rejected) — Option A** (Standalone lightweight agent runtime). Redundant against Apache-2.0 CNCF/AAIF projects and infeasible to harden responsibly in 50–80 hours.
