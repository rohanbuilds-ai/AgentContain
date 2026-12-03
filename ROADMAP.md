# AgentContain Roadmap

`v0.1.0` establishes AgentContain's fail-closed contract schema, rootless Docker conformance suite, host cgroup v2 collector, positive/negative calibration, and reproducible benchmarking CLI.

## Post-`0.1.0` Planned Directions

- **M6.x / `0.2.0` — DNS Coverage Closure (`mock_dns_blocked`):**
  - Integrate an operator-authorized, digest-pinned minimal DNS responder (e.g., `coredns/coredns`, Apache-2.0) inside `ControlledNetworkLab`'s existing `--internal` bridge with synthetic `.test.invalid` static zone resolution and functional `pos_ok=True` validation.
- **`0.3.0` — Native Linux & Comparative Runtime Adapters:**
  - Comparative conformance and latency evaluation on native bare-metal Linux with active **AppArmor**, delegated `cpuset`/`io.*` cgroup v2 controllers, and a secondary **`docker_gvisor`** (`runsc`) adapter.
- **Future Scope:**
  - Additional workload families modeling richer file/pipe/signal patterns and comparative container runtime conformance matrices.
  - Non-goals for `0.x`: SaaS dashboards, production agent orchestration, or unverified runtime self-certification.
