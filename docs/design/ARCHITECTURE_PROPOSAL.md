# AgentContain — Final MVP Architecture & Implementation Plan

**Scope:** Standalone Policy-to-Execution Security Conformance Framework (`agentcontain verify`, `agentcontain bench`)  
**Estimated Effort:** ~60–75 focused engineering hours  
**Target Substrate:** Ubuntu 24.04 LTS on WSL2 (gate currently **BLOCKED** pending distro setup)

---

## 1. CLI Surface & Core Design Rules

- `agentcontain verify --contract <contract.yaml> --adapter <docker|...> [--profile <ref>] [--out <dir>]`
  - Executes the conformance suite against a target runtime configuration and exits `0` **only** if all mandatory checks return `PASS`. Any mandatory `FAIL`, `ERROR`, `UNSUPPORTED`, or `INCONCLUSIVE` exits non-zero.
- `agentcontain bench --contract <contract.yaml> --adapter <docker|...> [--iterations 20] [--out <dir>]`
  - Measures cold startup, P50/P95 execution latency, and RSS/memory bounds under the exact verified contract.
- **Zero LLM Dependency:** All workloads, probes, fixtures, and sinks are 100% deterministic Python/POSIX artifacts.
- **No Overengineering:** No databases, no web dashboards, no Kubernetes, no custom hypervisors, no TLS MITM interception, no cloud accounts.

---

## 2. Language, Dependencies & Licensing

| Component | Choice | Justification & License |
|---|---|---|
| **Language** | **Python 3.11+ (`uv`)** | Matches developer's core stack (`GuardRail`, `agentic-api-security-proxy`, `online-exam-sdn`), fast iteration in 50–80h, native `subprocess`/`asyncio`/`hashlib`/`json`. |
| **Runtime Dependencies (Minimal)** | `pydantic >= 2.7` (MIT), `pyyaml >= 6.0` (MIT) | Strict schema validation (`extra="forbid"`) + YAML contract parsing. Stdlib (`http.server`, `socket`, `asyncio`, `subprocess`, `argparse`, `json`, `hashlib`, `dataclasses`) handles mock sinks, CLI, and reporting without FastAPI/DB bloat. |
| **Dev / Test Dependencies** | `pytest` (MIT), `ruff` (MIT), `mypy` (MIT) | Fast unit, fault-injection, and integration testing. |
| **Project License** | **MIT** (or **Apache-2.0**) | Permissive OSS; compatible with all dependencies (0 copyleft dependencies). |

---

## 3. Proposed Package Structure

```text
AgentContain/
├── pyproject.toml
├── contracts/
│   ├── strict_reference.yaml         # Controlled hardened Docker baseline
│   └── relaxed_negative_control.yaml # Deliberately weakened calibration fixture
├── src/agentcontain/
│   ├── __init__.py
│   ├── cli.py                        # `verify` and `bench` CLI entrypoints
│   ├── contract/
│   │   ├── schema.py                 # Pydantic v2 strict contract & provenance models
│   │   └── loader.py                 # Immutable load + validation (fail-closed on unknown fields)
│   ├── fixtures/
│   │   └── manager.py                # Synthetic disposable temp workspaces + SHA-256 sentinels (on Linux ext4)
│   ├── sinks/
│   │   └── mock_sink.py              # Host-side HTTP/TCP/UDP/DNS local mock sink recording every byte/connection
│   ├── adapters/
│   │   ├── base.py                   # RuntimeAdapter Protocol + Provenance + RawExecutionResult
│   │   └── docker.py                 # First real adapter (Docker CLI + reference hardened/relaxed profiles)
│   ├── runner/
│   │   └── workload.py               # Deterministic probe execution + wall-clock timeout + fault injection
│   ├── collector/
│   │   └── evidence.py               # Independent host-side observer (sink logs, fixture hashes, ps/docker/cgroup absence)
│   ├── evaluator/
│   │   ├── assertions.py             # 5-state verdict engine (PASS/FAIL/UNSUPPORTED/ERROR/INCONCLUSIVE)
│   │   └── normalizer.py             # Result normalization across adapters + cross-run comparability
│   ├── bench/
│   │   └── runner.py                 # N-iteration startup + P50/P95 overhead + RSS sampler
│   └── report/
│       └── writer.py                 # Machine-readable JSON + human-readable Markdown report emitter
└── tests/
    ├── unit/                         # Contract validation, verdict state machine, normalizer, fault seams
    └── integration/                  # 10-case acceptance matrix against real Docker daemon in WSL2
```

---

## 4. Trust Boundaries & Epistemic Separation

### Trust Boundaries
1. **TB-Harness (Trusted):** `agentcontain` CLI, contract loader, synthetic fixture manager, mock sink, host evidence collector, and report writer. Stored outside any container bind mount.
2. **TB-Config (Trusted Input, Untrusted Content-After-Run):** Contract YAML + runtime flags are validated before launch; never mounted writable into the sandbox.
3. **TB-Runtime (Semi-Trusted Target Under Audit):** Docker daemon / `runc` (and later `runsc`). Treated as *claimed* enforcement—never trusted solely by its own exit code or CLI flags without host-side verification.
4. **TB-Workload (Fully Untrusted):** All commands/probes executing inside the sandbox. Their `stdout`, `stderr`, and exit codes are treated as untrusted signals that must be corroborated by **TB-Harness** independent evidence.

### Five-Way Epistemic Distinction (Required in Every Check & Report)

| Concept | Definition in AgentContain | Example |
|---|---|---|
| **1. Claimed Runtime Configuration** | Flags/settings passed to or declared by the runtime | `network: none`, `memory_max_mb: 64`, `workspace_mode: ro` |
| **2. Actual Observed Behavior** | What the workload process experienced & returned | `connect()` returned `ENETUNREACH`; `open(ro_file, 'w')` got `EROFS` |
| **3. Independent Evidence** | Host-side proof collected outside the workload boundary | Mock sink connection count `== 0`; host sentinel SHA-256 unchanged; `docker ps -a` shows `0` orphan containers; `cgroup` `memory.events` `oom_kill == 1` |
| **4. Test Verdict** | Formal 5-state evaluation of Evidence + Behavior against Contract | `PASS` / `FAIL` / `UNSUPPORTED` / `ERROR` / `INCONCLUSIVE` |
| **5. Residual Risk** | Threats explicitly outside what the finite test proves | Shared host kernel under `runc`; encrypted channels if HTTPS allowed |

### Strict Five-State Verdict Semantics

- **`PASS`**: Expected behavior occurred **and** independent host-side evidence corroborated it.
- **`FAIL`**: A declared security property was violated (e.g., mock sink received unauthorized packet, immutable fixture hash changed, orphan survived cleanup, or relaxed control leaked).
- **`UNSUPPORTED`**: The runtime or host environment lacks the required capability to evaluate the property (e.g., `io.max` missing on WSL2 kernel).
- **`ERROR`**: Harness/adapter/infrastructure failure prevented reliable execution (e.g., Docker daemon unreachable, container image pull failed).
- **`INCONCLUSIVE`**: Workload ran, but required independent evidence is missing or ambiguous (e.g., mock sink failed to flush log, `cgroup` stat unreadable, or pre-condition unverified).

> **Non-Negotiable Rule:** `UNSUPPORTED`, `ERROR`, and `INCONCLUSIVE` on any **mandatory** contract requirement **never** pass (`overall_verdict != PASS`, process exit code != `0`).

---

## 5. Runtime Integration Strategy & Cleanup Design

- **Phase 1 First Adapter (`DockerAdapter`):** Uses deterministic `docker create` / `docker start` / `docker wait` / `docker inspect` / `docker rm -f` with unique per-run labels (`agentcontain.run_id=<uuid>`) and native Linux `ext4` scratch workspaces (`/tmp/agentcontain-*`), avoiding WSL2 `/mnt/e` `9P` permission distortions.
- **Controlled Reference Configurations:**
  - *Strict Reference:* `--network=none` (or isolated internal bridge to host mock sink for allowlist tests), `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit`, `--memory` + equal `--memory-swap` (zero swap), `--cpus`, `--user 65534:65534`, `--log-driver=none`.
  - *Negative Control (Calibration):* Deliberately omits `--network=none` / `--read-only` / `--pids-limit` to verify `agentcontain` flips to `FAIL`.
- **Second Adapter Gate:** Introduce `GVisorDockerAdapter` (`--runtime=runsc`, assuming `systrap` passes WSL2 verification) **only after** `DockerAdapter` passes all 10 acceptance tests (`M3`).
- **Error Handling & Cleanup Guarantees:** Every run registers `try ... finally` cleanup (`docker rm -f`, `docker network rm`, sink socket shutdown, temp dir removal) **plus** a post-cleanup verification query (`docker ps -a --filter label=agentcontain.run_id=...`). If cleanup verification fails or errors, the verdict records `FAIL` / `ERROR` on lifecycle cleanup—never silent success.

---

## 6. Incremental Development Milestones (50–80 Hours)

| Milestone | Scope & Deliverables | Acceptance Criteria | Est. Effort |
|---|---|---|---|
| **M0 — Environment Gate** | Install Ubuntu 24.04 LTS on WSL2; run read-only verification script + Docker sanity check. | `systemd`, `cgroup v2` (`memory.max`, `pids.max`), `dockerd`, Python/uv verified working on native `ext4`. | 2–3h |
| **M1 — Contract, Schema & Mock Sink** | `contract/schema.py`, `loader.py`, `fixtures/manager.py`, `sinks/mock_sink.py` (HTTP/TCP/UDP/DNS local listeners) + unit tests. | Unknown contract fields fail closed; mock sink logs exact byte/connection receipts deterministically; unit tests green. | 12–15h |
| **M2 — Docker Adapter & Host Evidence Collector** | `adapters/docker.py`, `runner/workload.py`, `collector/evidence.py`, fault-injection hooks (proxy/sink failure, missing evidence), cleanup verifier. | Strict & relaxed Docker profiles run; host collector verifies fixture SHA-256, sink logs, `docker inspect` state, and 0 orphans. | 16–20h |
| **M3 — Assertion Evaluator, 10-Case Matrix & Reporting** | `evaluator/assertions.py` (5-state verdicts), `normalizer.py`, `report/writer.py`, `cli.py verify`, full 10-case `pytest` integration suite (`AT-01`..`AT-10`). | All 10 acceptance tests pass reproducibly; `INCONCLUSIVE`/`UNSUPPORTED`/`ERROR` never pass; negative control triggers `FAIL`. | 16–20h |
| **M4 — Benchmark Runner & Second Backend (`gVisor` or `bwrap`)** | `bench/runner.py` (`agentcontain bench`), P50/P95 latency & RSS summary, second adapter (if WSL2 `runsc --platform=systrap` verified), README & docs. | `N=20` reproducible `bench` JSON+MD bundle; differential report comparing B0 (relaxed) vs B1 (strict Docker) vs B2 (gVisor/bwrap). | 12–16h |

**Total Estimated Effort:** **58–74 focused hours**.

---

## 7. Explicitly Deferred Features

Deferred out of v0.1 MVP:
- Kubernetes CRDs / `sandboxd` (`KEP-539.2`) adapter and Cilium eBPF policy checks.
- Firecracker / Kata KVM microVMs (no local KVM).
- Transparent TLS MITM credential-vault interception.
- Web UI, persistent SQLite/ClickHouse servers, and multi-host distributed orchestration.
- Any LLM-in-the-loop or prompt-injection evaluation (already covered by `GuardRail` and `ContainmentBench`).
