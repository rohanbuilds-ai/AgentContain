# Sources & Verification Ledger

**Examination Date:** 2026-12-02  
**Scope:** Primary repositories, official documentation, release metadata, academic preprints, and local environment probes used in Phase 0 of AgentContain.

> **Verification Policy:** All versions, commit hashes, licenses, architectures, and limitations cited across Phase 0 artifacts were observed directly via GitHub REST API, raw upstream repository files, official documentation, arXiv metadata, or local read-only system commands on 2026-12-02. Unobserved items are explicitly marked as **Unverified** or **Unknown**.

---

## 1. Prior-Art Repositories & Official Documentation

| Project / Component | Official URL | Release / Commit Examined | License (Verified) | Primary Files / Pages Examined |
|---|---|---|---|---|
| **OpenShell (NVIDIA / CNCF)** | https://github.com/ai-openshell/openshell | `v0.1.11` / commit `9972314fa893` (`2026-12-02`) | `Apache-2.0` | `README.md`, `WINDOWS.md`, `SECURITY.md`, `docs/about/architecture.mdx`, `docs/about/support-matrix.mdx`, `docs/how-it-works/policies/overview.mdx`, `docs/extensibility/overview.mdx` |
| **Kubernetes Agent Sandbox** | https://github.com/kubernetes-sigs/agent-sandbox | `v1.0.12` / commit `8da263925cb8` (`2026-12-01`) | `Apache-2.0` | `README.md`, GitHub repository metadata, https://agent-sandbox.sigs.k8s.io |
| **gVisor** | https://github.com/gvisor/gvisor | `release-20261130.0` | `Apache-2.0` | `README.md`, https://gvisor.dev/docs/ (platforms / Systrap / security model) |
| **Firecracker** | https://github.com/firecracker-microvm/firecracker | `v1.18.0` | `Apache-2.0` | `README.md`, GitHub release metadata |
| **Kata Containers** | https://github.com/kata-containers/kata-containers | `4.4.0` | `Apache-2.0` | `README.md`, GitHub release metadata |
| **Docker / Moby** | https://github.com/moby/moby | `docker-v29.10.1` | `Apache-2.0` | GitHub release metadata, Docker Rootless & Ubuntu 24.04+/25.04 AppArmor documentation |
| **Bubblewrap** | https://github.com/containers/bubblewrap | `v0.13.1` | `LGPL-2.1` (`COPYING` inspected; GitHub API reports `NOASSERTION`) | `README.md`, `COPYING` |
| **NsJail** | https://github.com/google/nsjail | `3.6` | `Apache-2.0` | `README.md`, GitHub release metadata |
| **E2B (SDKs & Runtime)** | https://github.com/e2b-dev/E2B <br> https://github.com/e2b-dev/runtime | `@e2b/code-interpreter-python@2.11.14` / `2026.30` | `Apache-2.0` | `E2B/README.md`, `runtime/README.md` |
| **Daytona** | https://github.com/daytonaio/daytona | `v0.190.0` (Archived; core moved private June 2026) | `none` on GitHub metadata (`LICENSE` returned HTTP 404 on `main`; historical Apache-2.0 referenced) | `README.md`, GitHub repo metadata (`archived=True`) |
| **OpenSandbox (AAIF / Alibaba)** | https://github.com/opensandbox-group/OpenSandbox | `release-1.3.0` / commit `9035c72a0f37` (`2026-12-02`) | `Apache-2.0` | `README.md`, `SECURITY.md`, `docs/architecture/network/egress.md`, `docs/guides/credential-vault.md`, `benchmark/README.md` |
| **Microsoft Agent Governance Toolkit** | https://github.com/microsoft/agent-governance-toolkit | `v4.1.0` / commit `fcb9590f729f` (`2026-12-01`) | `MIT` | `README.md`, `docs/LIMITATIONS.md` |
| **Anthropic Sandbox Runtime (`srt`)** | https://github.com/anthropics/sandbox-runtime | `main` branch (`2026-12-02`) | `Apache-2.0` (via search summary; exact `LICENSE` file not separately downloaded) | `README.md` (full 1,343 lines including security & known limitations) |
| **Nono** | https://github.com/nolabs-ai/nono (`always-further/nono` redirects) | `main` branch (`2026-12-02`) | `Apache-2.0` (per `README.md` badge) | `README.md` |
| **Docker Sandboxes (`sbx`)** | https://github.com/docker/sbx-releases | N/A (discovered via search) | Commercial / Docker product docs | Search summary of Docker Sandboxes & GitHub Agentic Workflows integration |

---

## 2. Egress Proxy & Network Policy Primitives

| Project | Official URL | Latest Release Verified | License |
|---|---|---|---|
| **Envoy Proxy** | https://github.com/envoyproxy/envoy | `v1.40.2` | `Apache-2.0` |
| **Cilium** | https://github.com/cilium/cilium | `v1.20.5` | `Apache-2.0` |
| **Stripe Smokescreen** | https://github.com/stripe/smokescreen | `v1.0.1` | `MIT` |

---

## 3. Academic Research, Benchmarks & Standards

| Title | Identifier / URL | Authors / Origin | Verification Method |
|---|---|---|---|
| *Quantifying Frontier LLM Capabilities for Container Sandbox Escape* (`SANDBOXESCAPEBENCH`) | https://arxiv.org/abs/2603.02277 (`2026-03-01`) | Marchand et al. (2026) | arXiv metadata & abstract retrieved directly |
| *ContainmentBench: Trace-Based Evaluation of Post-Exposure Containment in Tool-Using LLM Agents* | https://arxiv.org/abs/2607.23999 (`2026-07-27`) | Lan et al. (2026) | arXiv metadata & abstract retrieved directly |
| *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* | https://arxiv.org/abs/2406.13352 | Debenedetti et al. | Web search grounding |
| *AgentTrust* | https://arxiv.org/abs/2605.04785 / https://arxiv.org/abs/2606.08539 | Yang (2026) | Web search grounding |
| *Cross-Session Persistent-Memory Attack Analysis* (cited in Microsoft AGT `LIMITATIONS.md`) | https://arxiv.org/abs/2605.06158 (May 2026) | Dai et al. (2026) | Directly observed citation in `microsoft/agent-governance-toolkit/docs/LIMITATIONS.md` |
| *JailbreakBench / Adaptive Attacks* (cited in Microsoft AGT `README.md`) | https://arxiv.org/abs/2404.02151 (ICLR 2025) / https://arxiv.org/abs/2404.01318 | Andriushchenko et al.; Chao et al. | Directly observed citation in `microsoft/agent-governance-toolkit/README.md` |
| *OWASP Top 10 for LLM Applications (2025) & Agentic Security Initiative* | https://genai.owasp.org/ | OWASP | Web search grounding + Microsoft AGT / GuardRail references |

---

## 4. Developer's Existing Repositories (Verified Read-Only)

| Repository | URL | Language | Key Observed Capabilities |
|---|---|---|---|
| **GuardRail** | https://github.com/rohanbuilds-ai/GuardRail | Python | FastAPI + MCP (`stdio`) + SQLite evaluation lab; deterministic offline mock provider; 30-scenario red-team suite across 10 threat categories; 76 tests; MIT License |
| **agentic-api-security-proxy** | https://github.com/rohanbuilds-ai/agentic-api-security-proxy | Python | Inline fail-closed FastAPI security proxy; RBAC + BOLA tenant isolation; outbound recursive DLP redaction; SHA-256 hash-chained SQLite audit store with SQL triggers; Docker Compose network isolation; 16-scenario security eval + 61 tests |
| **online-exam-sdn** | https://github.com/rohanbuilds-ai/online-exam-sdn | Python | Custom OpenFlow 1.3 SDN controller + Mininet + Linux HTB QoS; P95 latency, throughput, loss, and Jain's Fairness Index benchmarks; 38 tests |
| **page-cache-tenant-harm** | https://github.com/rohanbuilds-ai/page-cache-tenant-harm | Shell / Python / C | Pre-registered empirical systems study (SHA-256 tracked); 39-study review; libCacheSim simulations + Linux 6.18.44 kernel cgroup v1 & `bpftrace` experiments; MIT / CC-BY-4.0 |
