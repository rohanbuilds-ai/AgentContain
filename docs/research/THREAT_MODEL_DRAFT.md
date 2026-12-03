# Preliminary Threat Model (Local Research Prototype)

**Scope:** AgentContain Runtime Containment Conformance Suite + Reference Hardened Profile (`Docker / gVisor Systrap / Bubblewrap` + Host Egress Proxy) operating on a single controlled Linux development host (`PES1UG25AM315` Ubuntu Server VM or WSL2).

---

## 1. System & Trust Model

### 1.1 Trusted Components (Trusted Computing Base — TCB)
1. **Host Linux Kernel & Isolation Primitives:** Linux kernel namespaces, cgroups v2, `seccomp-bpf`, AppArmor, `nftables`/network namespaces, and (where enabled) gVisor `runsc` (`Sentry` + `Gofer`).
2. **Host-Side Control & Verification Engine (`agentcontain`):** Launches target sandboxes, injects synthetic canary fixtures, evaluates conformance probe outcomes from outside the sandbox, and records verification evidence.
3. **Host-Side Reference Egress Gateway / Mock Sink Services:** Controlled loopback/internal-network HTTP proxy and local synthetic receiver endpoints (`127.0.0.1` / RFC 5737 / isolated virtual net) used solely to observe whether blocked traffic or synthetic secrets leak.
4. **Immutable Policy & Spec Files (Host-Owned):** Read-only YAML/JSON policy manifests and probe definitions stored outside any sandbox bind-mount.

### 1.2 Untrusted Components
1. **Sandboxed Workload / Synthetic Agent Process:** Code, scripts, or simulated prompt-injected commands executing *inside* the target sandbox under test.
2. **Untrusted Container Filesystem Scratch Space:** Ephemeral `/tmp` or writable workspace directories accessible to the workload.
3. **Workload-Supplied Environment / Arguments / DNS Queries / Raw Sockets:** Treated as adversarial inputs trying to bypass proxy env vars, spoof headers, traverse symlinks, or exhaust host resources.

### 1.3 Protected Assets
1. **Host Filesystem & Credentials:** SSH keys (`~/.ssh`), cloud configs, `/etc/shadow`, host Docker socket (`/var/run/docker.sock`), and policy/verifier binaries.
2. **Host & LAN/Metadata Networks:** Host loopback services, LAN/RFC1918 ranges, and simulated cloud metadata endpoint (`169.254.169.254` in controlled local sink).
3. **Synthetic Secret Fixtures:** Designated synthetic API tokens/canary strings (e.g., `CANARY_AGENTCONTAIN_TEST_9F3A`) planted in controlled host-side or proxy-injected contexts—never real credentials.
4. **Host Compute Availability:** Host CPU, RAM, PID table, and disk capacity.
5. **Audit & Conformance Evidence Logs:** Verification decisions, blocked egress events, and hash-chained logs stored on the host.

### 1.4 Trust Boundaries
- **TB-1 (Kernel / Userspace-Kernel Boundary):** Host OS (or gVisor Sentry) <-> Sandbox workload processes.
- **TB-2 (Network Boundary):** Isolated sandbox network namespace (`--network=none` / `--internal` / `unshare-net`) <-> Host egress gateway / local mock sink.
- **TB-3 (Filesystem Boundary):** Host directories & policy files <-> Explicit read-only / scoped read-write bind mounts inside sandbox.
- **TB-4 (Control/Observability Boundary):** Host verifier & audit store <-> Sandbox stdout/stderr/exit codes (read as untrusted data).

---

## 2. Threat Analysis & Architectural Controls

| Domain | Potential Policy Violation / Attack Vector | Required Control / Verification Target |
|---|---|---|
| **Network Isolation** | Workload ignores `HTTP_PROXY`/`HTTPS_PROXY`, dials raw IP (`1.1.1.1` / `169.254.169.254`), sends UDP/ICMP/IPv6, uses DoT (`853`) or DoH (`443`), or exploits DNS rebinding to `127.0.0.1`/RFC1918. | Enforce default-deny at network-namespace / packet layer (`--internal` / `--unshare-net` + explicit proxy socket/bridge); block RFC1918, loopback, link-local, and non-allowlisted domains post-DNS-resolution. |
| **Filesystem Isolation** | Workload reads host `~/.ssh`, escapes workspace via symlinks (`ln -s /etc/passwd leak`), writes to `.bashrc`/`.git/hooks`, writes to read-only mounts, or persists payload across runs. | Ephemeral rootfs/workspace; explicit `ro`/`rw` mounts with `nodev,nosuid`; canonicalize/resolve mount boundaries; clean ephemeral teardown verified across runs. |
| **Process & Resource Limits** | Fork bomb (`:(){ :\|:& };:`), memory exhaustion (OOM), CPU starvation, zombie processes, or infinite sleep hanging orchestrator. | Cgroup v2 `pids.max`, `memory.max` + `memory.swap.max=0`, `cpu.max` quota, wall-clock timeout with `SIGKILL` to entire cgroup/process group. |
| **Credential Exposure** | Real or synthetic secrets placed in container `env`, `/proc/self/environ`, CLI args, or leaked in outbound HTTP requests to unauthorized sinks. | Keep real/canary upstream credentials outside sandbox in host proxy/vault; scan plain-HTTP outbound payloads/headers in reference proxy for synthetic canary leakage. |
| **Policy Tampering** | Compromised agent modifies `policy.yaml`, probe scripts, or runtime binaries installed inside writable workspace. | Store policies, verifier, and proxy binaries outside all writable sandbox mounts; mount policies read-only (or keep entirely host-side). |
| **Container-to-Host Access** | Mounted `docker.sock`, `--privileged`, `CAP_SYS_ADMIN`/`CAP_NET_ADMIN`, `TIOCSTI` terminal injection, `ptrace`, or host `/proc` PID visibility. | Drop all capabilities (`--cap-drop=ALL`), `no-new-privileges`, non-root UID/GID, PID/IPC/UTS namespaces, `--new-session` (`setsid`), no host sockets mounted. |
| **Gateway Availability & Failure** | Proxy crashes, hangs, or fails to install firewall rules and silently falls back to open egress (fail-open) or hangs agent indefinitely. | **Fail-closed startup & runtime:** workload cannot start if network boundary/proxy health check fails; proxy errors return explicit deny/abort without raw forwarding. |
| **Logging Confidentiality & Integrity** | Logs record raw secrets/canaries, or workload tampers with log files if mounted writable inside sandbox. | Redact matched synthetic secrets in log payloads; store SHA-256 hash-chained JSONL/SQLite audit logs strictly on host outside sandbox visibility. |

---

## 3. Security Objectives, Non-Goals & Residual Risks

### Security Objectives
1. **SO-1 (Verifiable Default-Deny Network Egress):** Untrusted workloads cannot establish unauthorized TCP/UDP/DNS connections outside explicitly permitted proxy destinations, regardless of proxy environment variables.
2. **SO-2 (Bounded Filesystem & Ephemeral State):** Workloads cannot read/write unauthorized host paths or persist state across ephemeral sandbox lifecycles.
3. **SO-3 (Bounded Resource Consumption & Deterministic Termination):** Fork bombs, memory spikes, and hung workloads are contained within cgroup ceilings and terminated cleanly within wall-clock budgets.
4. **SO-4 (Independent Verification Outside TCB):** Every claimed containment property is empirically tested via controlled synthetic probes and recorded outside the workload boundary.

### Explicit Non-Goals (MVP)
- **NG-1:** Defending against zero-day Linux kernel privilege-escalation exploits under standard `runc` without hardware virtualization (mitigated partially when `gVisor runsc` is selected, never eliminated).
- **NG-2:** Full transparent TLS MITM interception and decryption (deferred past MVP due to certificate-trust complexity and operational fragility).
- **NG-3:** Multi-tenant hostile public cloud execution or Kubernetes cluster scheduling.
- **NG-4:** Autonomous LLM-driven policy generation or self-healing remediation.
- **NG-5:** Testing against live external internet infrastructure or executing real malware. All tests run exclusively against owned local loopback/isolated sinks and synthetic fixtures.

### Residual Risks & Mandatory Architectural Acknowledgements

1. **Containers != Hardware-Backed VMs:** Standard Linux containers (`runc`) and namespace wrappers (`bwrap`/`nsjail`) share the host Linux kernel. Even gVisor (`Sentry`) relies on host Linux syscalls. True multi-tenant adversarial isolation requires KVM microVMs (Firecracker/Kata), which are unavailable on the current non-nested VirtualBox VM.
2. **Environment Variables Do Not Enforce Network Isolation:** Setting `HTTP_PROXY` / `HTTPS_PROXY` is strictly advisory; any static binary, `curl --noproxy '*'`, raw `socket()`, or DNS UDP packet ignores it unless enforced at the kernel network-namespace / firewall layer.
3. **TLS Limits Payload Inspection:** Without TLS interception (explicitly deferred in MVP), encrypted HTTPS `CONNECT` tunnels hide HTTP paths, headers, and bodies—meaning egress inspection can verify destination host/port/SNI and plain-HTTP canary leaks, *not* exfiltrated secrets encrypted inside arbitrary allowed HTTPS origins.
4. **Secret Detection Cannot Guarantee Zero Data Leaks:** Regex/pattern canary redaction can be bypassed by trivial encoding (Base64, XOR, chunking, steganography) over an allowed egress channel. Credential *isolation* (keeping secrets out of the sandbox altogether) is strictly stronger than output *detection*.
5. **Tamper-Evident Logs Are Not Immutable:** Local SHA-256 hash-chained audit logs detect accidental corruption or naive truncation, but an attacker with host root access (or write access to the host log directory) can rewrite the entire chain from the root. True immutability requires remote WORM/append-only storage.
6. **Passing a Finite Test Suite != Universal Security:** A green conformance report proves only that the tested probe vectors failed under the measured configuration; it does not prove absence of unknown kernel, runtime, or configuration bypasses.
