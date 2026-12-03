# Prior-Art Technical Analysis

**Date Examined:** 2026-12-02  
**Methodology:** Primary-source inspection of GitHub repositories, release metadata, `README.md`, `SECURITY.md`, architecture/limitation documents, and arXiv abstracts. Each entry separates **Confirmed Facts** (directly observed), **Reasonable Inferences**, and **Unknowns** (unverified in this phase). Features are never inferred absent solely from omission in a `README.md`.

---

## 1. AI Agent Runtime & Sandbox Platforms

### 1.1 NVIDIA / CNCF OpenShell
- **Official Source URL:** https://github.com/ai-openshell/openshell (docs: https://docs.nvidia.com/openshell/latest/index.html)
- **Release / Commit Examined:** `v0.1.11` / commit `9972314fa893` (`2026-12-02T12:27:41Z`)
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Actual Supported Features:** Policy-governed agent sandboxes (filesystem, process UID/GID, binary-attributed network egress, provider credential injection without exposing raw secrets), formal verification of policy diffs via `openshell-prover` (Z3-backed), policy advisor, gRPC extensibility (gateway interceptors, supervisor middleware, compute drivers, credential drivers, isolation backends), OpenTelemetry trace relay (`192.0.0.8:4318`), Python/TS/Go/Rust SDKs.
- **Isolation Architecture:** Three-plane split: **Gateway** (control plane) ↔ **Supervisor** (trusted sidecar/process outside sandbox boundary) ↔ **Sandbox** (`openshell-sandbox` static musl binary inside workload boundary). On Linux: non-root identity, zero Linux capabilities, **Landlock LSM** (ABI >= 3) for filesystem rules, and **seccomp user-notification** (`SECCOMP_IOCTL_NOTIF_ADDFD`) + `/proc/<pid>/mem` or `process_vm_readv` for binary identification. Compute backends: Docker, Podman, Kubernetes (Helm), MicroVM (`libkrun`), and experimental native Windows (`windows` branch via Microsoft MXC).
- **Network Enforcement Mechanism:** Outer network fence (Docker/Podman workload container has networking turned off; K8s `NetworkPolicy` allows only supervisor; VM has no net device) + mediated HTTP/2+TLS+JWT Sandbox Protocol channel over Unix socket / TCP / vsock. All TCP/DNS syscalls intercepted by seccomp user-notif, attributed to calling binary via `/proc`, and relayed to supervisor proxy which enforces host/method policy and injects provider credentials.
- **Security Assumptions & Limitations:**
  - *Confirmed:* Requires Linux kernel >= 6.2 with Landlock ABI >= 3, nested seccomp user-notif (`SECCOMP_ADDFD_FLAG_SEND`), task-memory read access, and `SO_BINDTODEVICE` without extra capabilities; fails closed if probes fail. `getpeername()` inside sandbox sees `127.0.0.1` (local relay). Native Windows MXC branch (`WINDOWS.md`) explicitly warns it is *"not a production-qualified security boundary"* (outer fence, exclusive egress, and live revocation unverified; loopback exception can expose host services).
  - *Inference:* Because the agent shares the container/guest with `openshell-sandbox` (which binds/owns the child process), kernel-level isolation between workload and host still depends on the outer compute driver (Docker vs MicroVM).
  - *Unknown:* Empirical resistance of OpenShell's `openshell-sandbox` binary to adversarial workloads trying to bypass Landlock/seccomp-unotif or exhaust supervisor streams was not tested live in Phase 0.
- **Deployment & Resource Requirements:** Linux (x86_64/arm64, glibc >= 2.28 for gateway), macOS Apple Silicon (Docker Desktop), or Windows WSL2 (experimental); Docker/Docker Desktop >= 28.0, Podman 5.x, K8s 1.33, or KVM for MicroVM. Requires Z3 linkage for prover.
- **Relevant Extensibility:** Typed gRPC extension points with `PeerMetadata` capability negotiation: **Supervisor Middleware** (inspect/transform/deny allowed HTTP/WS traffic *before* credential injection), **Gateway Interceptors**, **Drivers**, and **Isolation Backends**.
- **Evidence-Supported Gaps:**
  1. `openshell-prover` formally verifies *declared policy rules* against boundaries, **not** whether the live runtime/driver actually enforces containment at OS/network/syscall layers (especially called out in `WINDOWS.md`: *"Passing build or E2E checks does not establish the missing security guarantees"*).
  2. Heavy operational footprint (Rust gateway, supervisor, Docker >= 28.0 or K8s 1.33, Z3 prover) for lightweight CI/student/single-developer conformance checks.
- **Integration / Contribution Opportunity:** Target OpenShell as a high-priority runtime under an independent containment conformance suite; or build a **Supervisor Middleware** extension (gRPC) for synthetic-DLP / PII response & payload scanning.

### 1.2 OpenSandbox (AAIF / Alibaba)
- **Official Source URL:** https://github.com/opensandbox-group/OpenSandbox (https://open-sandbox.ai)
- **Release / Commit Examined:** `release-1.3.0` / commit `9035c72a0f37` (`2026-12-02T11:54:14Z`)
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Actual Supported Features:** Unified lifecycle FastAPI server + `execd` in-sandbox execution daemon; local Docker and Kubernetes backends; **Fast Sandbox** (Firecracker + OverlayBD with memory+disk pause/resume); multi-tier container hardening (`Kata`, `PeerPods`, `execd` privilege reduction); **Egress** sidecar (`dns+nft`, `reachable.ports.cap`, chained upstream proxy forward mode); **Credential Vault** (transparent MITM TLS credential injection + secret redaction); Python/TS/Go/Java/Kotlin/C# SDKs, CLI (`osb`), MCP, and `opensandbox-bench` performance suite.
- **Isolation Architecture:** Separates lifecycle control plane (FastAPI), direct data plane (`execd`, ingress), and outbound network enforcement (egress sidecar sharing netns in Classic mode, or shared egress process per Fastlet Pod in Fast Sandbox mode). Supports Docker containers, Kata VMs, and Firecracker microVMs.
- **Network Enforcement Mechanism:** Two-layer enforcement in `dns+nft` mode: Layer 1 DNS proxy on port 53 (`NXDOMAIN` for denied domains, `SERVFAIL` if nft update fails); Layer 2 `nftables` default-deny packet filter populated by DNS-resolved IPs with bounded leases and grace windows. Drops DoT (853) and optionally DoH (443). Supports transparent `mitmproxy` L7 interception for Credential Vault. Fail-closed startup (sidecar exits if redirect/nft rules cannot install).
- **Security Assumptions & Limitations:**
  - *Confirmed (`docs/architecture/network/egress.md`, `credential-vault.md`):*
    - **gVisor incompatible** with `egress` (`gVisor` lacks required `nftables` features).
    - Conflicts with other transparent service meshes (e.g., Istio/Envoy) in the same netns.
    - In `credential-bound` TLS mode, bound hosts are **HTTP/1.1 only** (HTTP/2 denied; no-SNI/ECH pass opaquely without decryption), and unbound HTTPS loses L7 audit visibility.
    - Actions v1 restart recovery has a recorded compatibility limitation (missing/stale v1 vault file resolves to empty state rather than failing closed).
    - Complex edge cases documented in PR-gated CI run `43998800123` (e.g., AC6 source-address reuse initially falsely passed by comparing pre-SNAT guest IP instead of post-SNAT egress IP).
- **Deployment & Resource Requirements:** Local quickstart requires Docker + Python 3.10+ (`uv`); Fast Sandbox requires bare-metal/KVM Kubernetes nodes with Firecracker + OverlayBD.
- **Relevant Extensibility:** OpenAPI specs for lifecycle/exec/egress, `opensandbox-bench` Go harness, chained upstream forward proxy mode (`mode="forward"`).
- **Evidence-Supported Gaps:**
  1. `opensandbox-bench` measures *performance, density, OOM, and rollout disruption*, not cross-runtime security containment conformance.
  2. Complex `dns+nft` + `mitmproxy` + SNAT state machine creates subtle regressions (like the AC6 SNAT test flaw) that benefit from an independent black-box verification suite.
- **Integration / Contribution Opportunity:** Run conformance tests against OpenSandbox's local Docker + egress profile; contribute regression probes for DNS lease expiry, IPv6/UDP/DoH leaks, and post-SNAT isolation.

### 1.3 E2B (`e2b-dev/E2B` & `e2b-dev/runtime`)
- **Official Source URL:** https://github.com/e2b-dev/E2B and https://github.com/e2b-dev/runtime
- **Release / Commit Examined:** `@e2b/code-interpreter-python@2.11.14` (`E2B`); `2026.30` (`runtime`)
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Actual Supported Features:** Managed cloud & self-hosted (`E2B Embed`, Terraform) Firecracker microVM sandboxes; sub-200ms snapshot restore via `userfaultfd` lazy memory paging + CoW rootfs; live pause/resume/fork; `envd` in-VM RPC/REST daemon; persistent volumes; short-lived workload identity; ClickHouse/OpenTelemetry observability; Python & JS/TS SDKs, Code Interpreter, Desktop.
- **Isolation Architecture:** One Firecracker microVM per sandbox inside its own cgroup and network namespace; hardware-virtualized guest kernel via KVM. Control plane (`packages/api`) separated from per-node orchestrator (`packages/orchestrator`).
- **Network Enforcement Mechanism:** Per-sandbox `nftables` egress firewall with SNI/Host-inspecting domain allow and deny lists; edge routing via `client-proxy` with per-sandbox access tokens.
- **Security Assumptions & Limitations:**
  - *Confirmed:* Requires Linux host with KVM (`/dev/kvm`). Full stack relies on PostgreSQL, Redis, ClickHouse, object storage, and Go orchestrator.
  - *Inference:* SNI/Host-based allowlisting without full TLS termination can be vulnerable to domain fronting or SNI-vs-Host mismatch if not checked consistently at L7.
  - *Unknown:* Exact behavior of E2B Embed's `nftables` firewall against non-TCP/IPv6/DNS-tunneling edge cases was not inspected at source-line level.
- **Deployment & Resource Requirements:** Single-node `E2B Embed` via Docker Compose on Linux + KVM; cloud deployment via Terraform (AWS/GCP/Azure) or K8s. Not runnable inside VirtualBox VM without nested KVM.
- **Relevant Extensibility:** Custom template recipes (from Docker images), `envd` Connect RPC/REST API, OpenTelemetry export.
- **Evidence-Supported Gaps:** Heavy infrastructure stack + mandatory KVM; unavailable on standard Windows laptops/non-KVM VMs.

### 1.4 Kubernetes Agent Sandbox (`kubernetes-sigs/agent-sandbox`)
- **Official Source URL:** https://github.com/kubernetes-sigs/agent-sandbox (https://agent-sandbox.sigs.k8s.io)
- **Release / Commit Examined:** `v1.0.12` / commit `8da263925cb8` (`2026-12-01T23:39:15Z`)
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Actual Supported Features:** Kubernetes SIG Apps CRDs (`Sandbox`, `SandboxTemplate`, `SandboxWarmPool`, `SandboxClaim`) for stateful singleton agent pods with stable hostnames, PVC persistence, hibernation/auto-resume, scheduled deletion, optional `sandbox-router` reverse proxy, Go/Python (`k8s-agent-sandbox`)/TS SDKs.
- **Isolation Architecture:** Pure Kubernetes orchestrator; explicitly states in `README.md` that it delegates isolation to underlying `RuntimeClass` providers (**gVisor** or **Kata Containers**).
- **Network Enforcement Mechanism:** Delegates to Kubernetes `NetworkPolicy` and cluster CNI (e.g., Cilium for FQDN/L7 egress filtering).
- **Security Assumptions & Limitations:**
  - *Confirmed (`README.md`):* Provides **zero extra kernel isolation by itself** if nodes lack gVisor/Kata `RuntimeClass`; singleton-only (non-replicated); requires Kubernetes >= 1.25 (1.29+ recommended; Gateway API v1.5.0 requires K8s >= 1.31); PVC orphan/garbage-collection race edge cases noted in search findings.
- **Deployment & Resource Requirements:** Full Kubernetes cluster (1.29+ recommended) + CNI enforcing `NetworkPolicy` + gVisor/Kata node runtimes.
- **Relevant Extensibility:** Standard K8s CRDs, `SandboxTemplate`, `SandboxWarmPool`, `sandbox-router`.
- **Evidence-Supported Gaps:** Not a standalone local developer runtime; depends entirely on cluster admin configuring CNI egress policies and `RuntimeClass` properly (prime candidate for automated conformance testing to verify cluster policies actually hold!).

### 1.5 Microsoft Agent Governance Toolkit (`microsoft/agent-governance-toolkit`)
- **Official Source URL:** https://github.com/microsoft/agent-governance-toolkit
- **Release / Commit Examined:** `v4.1.0` / commit `fcb9590f729f` (`2026-12-01T11:30:31Z`)
- **Date Examined:** 2026-12-02
- **License:** `MIT`
- **Actual Supported Features:** Deterministic application-layer action interception (`agent-control-spec` / `agent-hooks`, YAML/Rego/Cedar rules, `ALLOW`/`DENY`/`MODIFY`/`STEP_UP`/`DEFER`), DID/Ed25519 zero-trust agent mesh (IATP), execution rings / budget & rate limits, signed tamper-evident audit trails, framework adapters (LangChain, AutoGen, LangGraph, Semantic Kernel, CrewAI, MCP), Python/TS/.NET/Go/Rust packages.
- **Isolation Architecture:** Application- and framework-layer middleware inside/beside the Python/TS/.NET agent process. Explicitly states in `docs/LIMITATIONS.md`: *"Application-layer middleware, NOT OS kernel / hardware isolation"*; recommends pairing with containers/gVisor/network policies underneath.
- **Network Enforcement Mechanism:** None at kernel/packet level (governs declared tool/API calls in app code).
- **Security Assumptions & Limitations:**
  - *Confirmed (`docs/LIMITATIONS.md`):*
    1. Governs *actions*, not *reasoning* or multi-step/cross-session attack chains across persistent memory (cites Dai et al., `arXiv:2605.06158`, 80–95% ASR).
    2. Audit logs record *attempts*, not external *outcomes*.
    3. Does not govern RAG/knowledge provenance.
    4. Assumes underlying OS/container/network isolation prevents code execution from bypassing the Python/SDK wrapper.
- **Deployment & Resource Requirements:** Python 3.11+ (`pip install "agent-governance-toolkit[full]"`), zero cloud dependencies, <0.1ms policy eval (5–50ms with Ed25519/mesh).
- **Relevant Extensibility:** Upstream `agent-control-spec` & `agent-hooks`, custom policy packs, framework adapters.
- **Evidence-Supported Gaps:** Explicitly leaves the **OS/network/container containment boundary** to external infrastructure and provides no runtime containment verification suite for that lower layer.

### 1.6 Anthropic Sandbox Runtime (`anthropics/sandbox-runtime`, `srt`)
- **Official Source URL:** https://github.com/anthropics/sandbox-runtime
- **Release / Commit Examined:** `main` branch (`README.md` inspected `2026-12-02`)
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0` (per search results; `LICENSE` file not separately fetched)
- **Actual Supported Features:** Zero-container CLI (`srt`) and TypeScript library for sandboxing local agents, bash commands, and MCP servers; dual filesystem (deny-read/allow-write) + network domain allowlist/denylist via host HTTP & SOCKS5 proxies; mandatory auto-protected files (`.bashrc`, `.git/hooks`, `.mcp.json`, `.vscode/`); Linux `apply-seccomp` static binary blocking `socket(AF_UNIX)` and `io_uring_*`.
- **Isolation Architecture:** OS-native without containers: **Linux** uses `bubblewrap` (`bwrap`) + `unshare-net` + Unix socket bridge (`socat`) + nested user/PID/mount namespace + `apply-seccomp` (`PR_SET_DUMPABLE=0`). **macOS** uses `sandbox-exec` (Seatbelt). **Windows** uses a restricted local user account (`srt-sandbox`) + write-restricted token + explicit ACLs + Windows Filtering Platform (WFP).
- **Network Enforcement Mechanism:** On Linux: network namespace removed, traffic routed through host HTTP/SOCKS5 proxies over bind-mounted Unix sockets (`socat` bridge). Enforces domain allow/deny + resolved-IP check against loopback/link-local/host IPs.
- **Security Assumptions & Limitations:**
  - *Confirmed (`README.md` Known Limitations):*
    - Linux currently uses `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` env vars; programs ignoring proxy env vars cannot connect (or inside `enableWeakerNestedSandbox` Docker mode, isolation is considerably weakened).
    - **No built-in violation logging on Linux** (must manually run `strace -f ... | grep EPERM`).
    - **9,000-arg `bwrap` limit** (~3,000 mounts; ~730 git repos can exhaust it).
    - Absent `denyWrite` paths require creating empty placeholder mountpoints on host (left behind on `SIGKILL`/OOM).
    - Allows domain-fronting risk on broad domains (`github.com`); no payload/credential inspection by default; Windows WFP rules do not follow thread impersonation or system services acting on the process's behalf.
- **Deployment & Resource Requirements:** Node.js/npm (`@anthropic-ai/sandbox-runtime`), `bubblewrap`, `ripgrep`, `socat` on Linux; minimal RAM/CPU.
- **Relevant Extensibility:** Library API (`@anthropic-ai/sandbox-runtime`), custom MITM/parent proxy hooks (noted as incomplete in new config format).
- **Evidence-Supported Gaps:** No Linux violation/audit log stream, no resource/cgroup limits (`CPU`/`RAM`/`PIDs`/`timeout`), no built-in synthetic-secret/DLP inspection, and complex `bwrap` mount edge cases.

### 1.7 Nono (`nolabs-ai/nono`)
- **Official Source URL:** https://github.com/nolabs-ai/nono
- **Release / Commit Examined:** `main` branch (`README.md` inspected `2026-12-02`)
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Actual Supported Features:** Single unprivileged Rust binary; per-tool ephemeral micro-sandboxes; capability-based profiles (`registry.nono.sh`); proxy-based credential injection with phantom tokens; L7 domain + HTTP method/path filtering; Sigstore skill/instruction attestation; SHA-256 cryptographic audit trail; atomic file rollback snapshots; Python (`nono-py`) & Rust FFI.
- **Isolation Architecture:** Kernel-enforced without root: **Landlock LSM** on Linux, **Seatbelt** on macOS; supports Linux, macOS, and Windows (WSL2).
- **Network Enforcement Mechanism:** Proxy-based L7 domain, HTTP method, and path filtering + phantom token credential injection.
- **Security Assumptions & Limitations:**
  - *Confirmed:* Pre-1.0 (`API stabilizing`); Windows supported only via WSL2.
  - *Inference:* Relying purely on Landlock (without mount/PID/network namespaces unless composed externally) does not hide host `/proc` PIDs or enforce cgroup memory/CPU limits on its own; `README` notes it *"composes with your existing infrastructure for defence in depth"*.
  - *Unknown:* Exact mechanism used to force non-proxy-aware binaries through Nono's proxy on Linux (e.g., Landlock TCP port restriction ABI >= 4 vs netns) was not inspected in source code.
- **Deployment & Resource Requirements:** Single static binary (Homebrew, Nix, curl installer); minimal overhead.
- **Relevant Extensibility:** Composable JSON profiles (`nono profile init --extends`), Python/Rust FFI bindings.
- **Evidence-Supported Gaps:** Pre-1.0, no built-in cross-runtime conformance benchmarking against Docker/gVisor/OpenShell.

### 1.8 Daytona (`daytonaio/daytona`)
- **Official Source URL:** https://github.com/daytonaio/daytona
- **Release / Commit Examined:** `v0.190.0` (Archived; `archived=True`)
- **Date Examined:** 2026-12-02
- **License:** `none` in GitHub metadata (`LICENSE` returned 404 on `main`; `README` links `v0.190.0/LICENSE`, historically Apache-2.0).
- **Actual Supported Features (Historical):** OCI/Docker-compatible composable sandboxes (<90ms claimed), stateful snapshots, Python/TS/Ruby/Go/Java SDKs, MCP server, PTY, audit logs, network limits.
- **Security Assumptions & Limitations:** **Core development moved to a private codebase in June 2026; public repo is archived and receives no security fixes or releases.**
- **Evidence-Supported Gaps:** Unsuitable as an open-source foundation due to archival and closed-source core shift.

---

## 2. Lower-Level Isolation & Virtualization Primitives

### 2.1 gVisor (`gvisor/gvisor`)
- **Official Source URL:** https://github.com/gvisor/gvisor (https://gvisor.dev)
- **Release / Commit Examined:** `release-20261130.0`
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Isolation Architecture:** Userspace application kernel (**Sentry**, written in Go) re-implementing Linux syscalls + separate **Gofer** process mediating host filesystem over 9P; Sentry itself confined by host `seccomp-bpf` (~55 syscalls). OCI runtime `runsc` integrates directly with Docker (`--runtime=runsc`) and Kubernetes (`RuntimeClass`).
- **Network Enforcement:** Userspace **Netstack** TCP/IP stack in Sentry; supports standard container netns, though incompatible with kernel `nftables` manipulation inside the sandbox (explicitly noted by OpenSandbox).
- **Limitations & Requirements:** Linux 5.6+ (`x86_64` / `arm64`). **`systrap` platform** (default) uses `SECCOMP_RET_TRAP` and **does not require `/dev/kvm`** (ideal for VMs/WSL2). Incurs 10–30%+ overhead on heavy syscall/I/O workloads; partial Linux syscall compatibility; Sentry vulnerabilities compromise sandbox kernel (mitigated by outer seccomp).

### 2.2 Firecracker (`firecracker-microvm/firecracker`)
- **Official Source URL:** https://github.com/firecracker-microvm/firecracker
- **Release / Commit Examined:** `v1.18.0`
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Isolation Architecture:** Minimal Rust VMM using Linux **KVM** (or AWS Nitro) to run dedicated guest Linux kernels with stripped virtio devices (`virtio-net`, `virtio-block`, `vsock`, `serial`); ~5 MiB VMM memory overhead; `jailer` applies cgroups/namespaces and drops privileges.
- **Limitations & Requirements:** **Requires `/dev/kvm`** (unavailable in `PES1UG25AM315` VirtualBox VM with `nested-hw-virt="off"`); lacks OCI/Docker image orchestration natively; demands custom rootfs/kernel/network tap plumbing.

### 2.3 Kata Containers (`kata-containers/kata-containers`)
- **Official Source URL:** https://github.com/kata-containers/kata-containers
- **Release / Commit Examined:** `4.4.0`
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Isolation Architecture:** OCI/CRI (`containerd` shimv2) runtime wrapping Pods/containers in hardware VMs via QEMU, Cloud Hypervisor, Firecracker, or built-in Rust `dragonball` VMM + guest `kata-agent`.
- **Limitations & Requirements:** **Requires hardware virtualization (Intel VT-x / AMD SVM via KVM)**; higher per-sandbox RAM footprint (tens to 100+ MB) and slower cold start (~150–500ms+) than gVisor or raw Firecracker.

### 2.4 Docker & Rootless Docker (`moby/moby`) + Docker Sandboxes (`sbx`)
- **Official Source URL:** https://github.com/moby/moby
- **Release / Commit Examined:** `docker-v29.10.1`
- **Date Examined:** 2026-12-02
- **License:** `Apache-2.0`
- **Isolation Architecture:** Shared host Linux kernel via namespaces, cgroups, default seccomp profile, AppArmor/SELinux, and dropped capabilities. **Rootless Docker** runs `dockerd` + containers in an unprivileged user namespace via RootlessKit + `slirp4netns` or `pasta`.
- **Network Enforcement:** Standard bridge/internal networks (`--internal` blocks external routing) or `iptables`/`nftables`; rootless relies on userspace NAT (`slirp4netns`/`pasta`), breaking raw sockets and masking source IPs.
- **Limitations:** Shared kernel means a single kernel CVE or misconfiguration (mounted `docker.sock`, `--privileged`, excessive caps) yields host escape. On Ubuntu 24.04+/25.04, `kernel.apparmor_restrict_unprivileged_userns=1` blocks Rootless Docker unless an AppArmor profile for `rootlesskit` or sysctl override is applied.
- **Note on Docker Sandboxes (`sbx`):** Commercial/Docker offering (`docker/sbx-releases`) wrapping coding agents in microVMs with private Docker daemons for CI/GitHub Agentic Workflows; not a lightweight open-source conformance layer.

### 2.5 Bubblewrap (`containers/bubblewrap`) & NsJail (`google/nsjail`)
- **Bubblewrap:** `v0.13.1`, **`LGPL-2.1`** (`COPYING` inspected). Minimal unprivileged namespace + bind-mount + `PR_SET_NO_NEW_PRIVS` CLI utility (`bwrap`). Setuid mode removed. **No built-in cgroup resource limits, no violation logs, and security depends entirely on caller-constructed CLI args** (must remember `--new-session` against `TIOCSTI` CVE-2017-5226, symlink/bind-mount hygiene, and `--unshare-net` leaves only `lo`, requiring external proxy plumbing).
- **NsJail:** `3.6`, **`Apache-2.0`**. Google process isolator with UTS/Mount/PID/IPC/Net/User/Cgroup/Time namespaces, **Kafel** seccomp-bpf DSL, built-in **cgroups v1/v2 + rlimits + wall-time timeouts**, `pasta` / `macvlan` networking, and Protobuf configs. Higher setup complexity; also blocked by Ubuntu 24.04+/25.04 `apparmor_restrict_unprivileged_userns=1` when run unprivileged without an AppArmor profile.

---

## 3. Established Egress Proxies & Network Policy Solutions

| Project | URL & Version | License | Mechanism & Relevance to AgentContain |
|---|---|---|---|
| **Envoy Proxy** | https://github.com/envoyproxy/envoy (`v1.40.2`) | `Apache-2.0` | High-performance C++ L4/L7 proxy; handles HTTP/gRPC/TLS SNI inspection, rate limits, and OTel logs. Heavy to configure for simple local dev, though used by Cilium and service meshes. |
| **Cilium** | https://github.com/cilium/cilium (`v1.20.5`) | `Apache-2.0` | eBPF kernel L3/L4/L7 + DNS-aware `CiliumNetworkPolicy` (embeds Envoy). Industry standard for K8s clusters, but requires K8s + eBPF CNI (out of scope for lightweight single-host MVP). |
| **Stripe Smokescreen** | https://github.com/stripe/smokescreen (`v1.0.1`) | `MIT` | Lightweight Go HTTP `CONNECT` egress proxy engineered specifically to block SSRF to RFC1918, loopback, and cloud metadata (`169.254.169.254`) using allow/deny IP/domain lists. Strong architectural reference for AgentContain's reference egress proxy! |
| **Squid / mitmproxy** | Mature OSS proxies | GPL-2.0 (Squid) / MIT (mitmproxy) | `mitmproxy` (MIT) is used directly by OpenSandbox for transparent L7 TLS credential injection; Squid is traditional forward proxy (GPL-2.0, heavier config). |

---

## 4. Relevant AI Agent Runtime Security Research (2024–2026)

1. **SANDBOXESCAPEBENCH (`arXiv:2603.02277`, March 2026, Marchand et al.):** Inspect AI CTF evaluation measuring **whether frontier LLMs can exploit container misconfigurations, privilege mistakes, and kernel/runtime weaknesses** to break out of Docker/OCI sandboxes. *Gap:* Evaluates LLM offensive exploit skill inside deliberately vulnerable containers, **not** deterministic black-box conformance of production agent runtime defenses (network egress, DNS/DoH bypasses, credential isolation, fail-closed proxies, cgroup limits).
2. **ContainmentBench (`arXiv:2607.23999`, July 2026, Lan et al.):** 504-scenario trace-based benchmark measuring **post-exposure containment in tool-using LLM agents** (comparing taint-only vs intent-ledger vs tool-boundary enforcement across 17,640+ records). *Gap:* Operates at the **agent tool-call/reasoning trace layer**, not OS/network/container containment.
3. **AgentDojo (`arXiv:2406.13352`, Debenedetti et al.) & AgentTrust (`arXiv:2605.04785` / `arXiv:2606.08539`, Yang 2026):** Dynamic prompt-injection and runtime tool-interception benchmarks. *Gap:* Application/prompt/tool-call layer only.
4. **Cross-Session Persistent-Memory Attacks (`arXiv:2605.06158`, May 2026, Dai et al.) & Adaptive Jailbreaks (`arXiv:2404.02151`, Andriushchenko et al.):** Prove prompt/model-level safety achieves up to 80–100% failure under adaptive or cross-session attacks, reinforcing why **deterministic enforcement outside the workload trust boundary** is mandatory.
5. **Developer's Prior Empirical Work (`GuardRail`, `agentic-api-security-proxy`, `page-cache-tenant-harm`):** Demonstrates existing mastery of deterministic red-team batteries, fail-closed HTTP DLP proxies with SHA-256 hash-chained SQLite audit logs, and pre-registered Linux kernel cgroup benchmarks.
