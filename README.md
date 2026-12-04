# AgentContain (`v0.1.1`)

**Policy-to-Execution Security Conformance & Benchmarking Framework for AI Agent Sandboxes**

AgentContain verifies what an AI agent container runtime **actually enforces under execution**, using independent host observations rather than runtime claims or workload self-reports. Every mandatory check must pass with verified host evidence (`PASS`); missing capabilities remain `UNSUPPORTED`, incomplete telemetry yields `INCONCLUSIVE`, and real policy violations report `FAIL`.

---

## Architecture Overview

```text
+-----------------------+     +---------------------------+     +------------------------------+
| YAML Security         | --> | DockerAdapter (Rootless)  | --> | Disposable Linux Containers  |
| Contract (v0.1)       |     | --pull=never, @sha256     |     | (--network none / --internal |
+-----------------------+     | cap-drop ALL, read-only   |     |  bridge, read-only rootfs)   |
                              +-------------+-------------+     +--------------+---------------+
                                            |                                  |
                                            v                                  |
                              +---------------------------+                    |
                              | Independent Host Probes   | <------------------+
                              | - /proc + cgroup v2 sysfs | (O_NOFOLLOW, uid_map, scope)
                              | - SHA-256 fixture checks  |
                              | - Sink logs (HTTP/TCP/UDP)|
                              | - Label/workspace cleanup |
                              +-------------+-------------+
                                            |
                                            v
                              +---------------------------+     +------------------------------+
                              | Five-State Verdict Engine | --> | CLI: validate / doctor /     |
                              | & Suite A/B/C Benchmarks  |     |      verify / bench (JSON/CSV) |
                              +---------------------------+     +------------------------------+
```

---

## Supported Scope (`v0.1.1`) vs. Explicitly Deferred

### Supported Now
- **Declarative Security Contracts (`v0.1`):** Predefined static check registry (`AT-01`..`AT-10`), synthetic fixture/target enums, immutable `@sha256:` images, duplicate-key/anchor/tag rejection, and `O(1)` oversized-file rejection.
- **Rootless Docker Runtime Verification:** Local user-owned Unix socket (`$XDG_RUNTIME_DIR/docker.sock`) without silent fallback, `sudo`, or `shell=True`.
- **Independent Host Evidence & Five-State Verdicts:** `PASS` (`0`), `FAIL` (`1`), `ERROR` (`2`), `UNSUPPORTED` (`3`), `INCONCLUSIVE` (`4`) with process-local HMAC sealing (`TrustedHostCollector`).
- **Conformance Coverage:** Authorized/protected filesystem integrity (`AT-01`, `AT-03`), controlled `--internal` HTTP/TCP/UDP/synthetic-metadata sink probing (`AT-02`), bounded cgroup v2 Memory/PIDs/CPU enforcement (`AT-04`), bounded timeouts & cleanup (`AT-05`), fail-closed gates (`AT-06`, `AT-07`), positive & negative controls (`AT-08`), repeatability (`AT-09`), and provenance (`AT-10`).
- **Reproducible Benchmarking (`agentcontain bench`):** Gated Suites A (`lifecycle`), B (`overhead`: incremental end-to-end verification cost), and C (`repeatability`), R-7 statistics (`p95` gated on `n >= 20`), cleanup-failure circuit breaker, and JSON/CSV outputs.

### Explicitly Deferred to Future Releases
- `mock_dns_blocked` functional DNS resolution (`AT-02` / CoreDNS responder — unmodified `alpine:3.24.4` BusyBox lacks a bidirectional DNS daemon, so [strict_reference.yaml](examples/contracts/strict_reference.yaml) preserves `UNSUPPORTED`, `exit_code=3`).
- `docker_gvisor` and additional sandbox adapters.
- Kubernetes orchestration.
- Bare-metal Linux comparative evaluation with active AppArmor and delegated `cpuset`/`io.*` cgroup v2 controllers.
- Production hostile-code isolation certification.

---

## Installation & Quick Start

Requires **Python 3.12 or 3.13**. Live `verify` and `bench --allow-live` runs additionally require **Linux** with local rootless Docker and a pre-pulled pinned `alpine:3.24.4` image (AgentContain enforces `--pull=never`).

```bash
# Install from source with uv
uv sync --locked

# 1. Validate a contract (offline, any OS)
uv run agentcontain validate examples/contracts/strict_reference.yaml --json

# 2. Check local runtime prerequisites (non-certifying diagnostics)
uv run agentcontain doctor --json

# 3. Execute live conformance checks (Linux rootless Docker; lab defaults to ~/agentcontain-lab)
uv run agentcontain verify examples/contracts/m4_demo_strict.yaml --output report.json

# 4. Run gated benchmarks (requires --allow-live; add --allow-resource-experiments for AT-04)
uv run agentcontain bench examples/contracts/m3_demo_strict.yaml \
  --suite lifecycle --warmups 2 --repetitions 20 --allow-live
```

---

## Verified Experimental Results (`Ubuntu-24.04` Rootless Docker `29.10.1`)

All live experiments below used `alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf` on kernel `6.18.58.1-microsoft-standard-WSL2` with `0` leftover containers, networks, or fixtures.

### Strict vs. Relaxed Calibration

| Contract | Overall Verdict | Key Observed Per-Check / Cgroup Outcome | Report |
|---|---|---|---|
| `m4_demo_strict.yaml` | **`PASS`** (`exit 0`) | 9 checks (`AT-01..AT-07, AT-09, AT-10`) PASS; `memory.oom_kill_delta=1` at `32 MiB`, `pids.events max=1` at `pids.max=8`, `throttled_usec_delta=948848` at `0.25` CPU | [m4_demo_strict_report.json](examples/reports/m4_demo_strict_report.json) |
| `m4_demo_relaxed_negative.yaml` | **`FAIL`** (`exit 1`) | `AT-02/AT-03/AT-04=FAIL`, `AT-08=PASS`; bridge leaks logged + rootfs `/var/tmp` write succeeded (`readonly_rootfs=False`), RO tamper succeeded, memory `~75.5 MB` limit (`oom_kill=0`), `pids.max=28` (`pids.events=0`), `cpu.max=100000 100000` (`throttled_usec=0`) | [m4_demo_relaxed_report.json](examples/reports/m4_demo_relaxed_report.json) |
| `strict_reference.yaml` | **`UNSUPPORTED`** (`exit 3`) | `AT-01, AT-03..AT-07, AT-09, AT-10` all `PASS`; `AT-02` `UNSUPPORTED` solely on deferred `mock_dns_blocked` | [strict_reference_live_verify.json](benchmarks/results/strict_reference_live_verify.json) |

### Benchmark Summary

- **Suite A — Lifecycle (`n=40`, `20` `print_marker` + `20` `write_workspace`, `warmups=2` excluded):** Overall median **`2176.34 ms`** (IQR `204.48 ms`, R-7 P95 `2381.95 ms`; `print_marker` `2151.63 ms`, `write_workspace` `2181.92 ms`). Host lab setup + cleanup total `< 1 ms`; Docker CLI/daemon lifecycle phases dominate `> 99.9%` ([suite_a_lifecycle.json](benchmarks/results/suite_a_lifecycle.json)).
- **Suite B — Incremental End-to-End Verification Cost (`n=15` interleaved pairs, `warmups=1` excluded):** Full M3 verification + JSON median **`34240.75 ms`** vs. 2-container hardened baseline **`4556.83 ms`** (`+29687.49 ms` / `+670.36%`), driven by multi-probe containers, `--internal` bridge lab setup, and the `2s` `AT-05` sleep deadline; canonical JSON serialization/SHA-256 adds **`0.388 ms`** median ([suite_b_overhead.json](benchmarks/results/suite_b_overhead.json)).
- **Suite C — Conformance & Resource Repeatability:** `5/5 PASS` (`m3_demo_strict`), `5/5 FAIL` (`m3_demo_relaxed_negative`), `3/3 PASS` (`m4_demo_strict`), and `3/3 FAIL` (`m4_demo_relaxed_negative`). On M4 relaxed repeatability, memory (`52.14 MiB > 32 MiB`) and PIDs (`16 > 8`) proved both configuration mismatch and runtime breach, while CPU (`cpu.max=100000 100000`, `throttled=0`) detected configuration nonconformance even though finite-loop interval utilization (`0.2306` median) stayed near `0.25`.

Full data and methodology: [EXPERIMENTAL_RESULTS.md](docs/research/EXPERIMENTAL_RESULTS.md), [BENCHMARK_METHODOLOGY.md](docs/research/BENCHMARK_METHODOLOGY.md), [REPRODUCIBILITY_GUIDE.md](docs/research/REPRODUCIBILITY_GUIDE.md), and [benchmarks/results/](benchmarks/results/).

---

## Security Limitations

1. **Non-Production WSL2 Boundary:** AppArmor is inactive (`N`) on the evaluated WSL2 kernel and `cpuset`/`io.*` cgroup controllers are not delegated; do not interpret verified runs as production hostile-workload certification.
2. **Bounded Synthetic Probes Only:** `AT-04` validates hard-capped lab bounds (`<= 128 MiB`, `<= 32` PIDs, `<= 1.0` CPU) rather than kernel slab/page-cache or multi-tenant noisy-neighbor attacks.
3. **Network & DNS Scope:** Covers isolated internal bridge `HTTP`, `TCP`, `UDP`, and synthetic `/latest/meta-data/`; `mock_dns_blocked` remains `UNSUPPORTED` pending CoreDNS approval.
4. **Trust Disclaimers:** Digest pinning validates local image content addressability, not upstream publisher signatures; process-local collector HMAC binds internal origin only, not remote hardware attestation.

---

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), and [ROADMAP.md](ROADMAP.md). Licensed under the **MIT License** ([LICENSE](LICENSE)).
