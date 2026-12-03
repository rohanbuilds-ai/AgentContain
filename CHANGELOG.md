# Changelog

All notable changes to **AgentContain** are documented in this file.

## [0.1.0] — v0.1.0 Initial Open-Source Release Candidate

### Added
- **Contract Engine & Safe Loader (`agentcontain validate`):** Pydantic v2 `AgentContainContract` schema (`0.1`), static check IDs (`AT-01`..`AT-10`), synthetic fixture/target enums, digest-pinned OCI image validation, and strict YAML loader rejecting duplicate keys, anchors/aliases, arbitrary tags, multi-document streams, and oversized inputs (`O(1)` pre-stat/bounded read).
- **Rootless Docker Runtime Adapter (`agentcontain doctor`):** Shell-free bounded subprocess execution (`BoundedSubprocessRunner`), validated local `unix://` endpoint resolution without silent fallback, local `@sha256:` image inspection (`--pull=never`), and non-certifying runtime diagnostics.
- **Independent Evidence & Five-State Verdicts (`agentcontain verify`):** Process-local HMAC-sealed `HostObservation` collectors separating host evidence from untrusted workload reports, `SyntheticFixtureManager` (`O_NOFOLLOW` SHA-256 verification and `0o711`/`0o1777` scoped cleanup), isolated `--internal` bridge HTTP/TCP/UDP/synthetic-metadata sink (`ControlledNetworkLab`), `HostCgroupCollector` (verified host PID `uid_map` + `docker-<cid>.scope` + 12 allowlisted `cgroup2fs` counters), and deterministic `PASS`/`FAIL`/`ERROR`/`UNSUPPORTED`/`INCONCLUSIVE` reporting.
- **Positive & Negative Calibration Controls:** Live detector sensitivity verification (`AT-08`) across network leaks, `:ro` tampering, memory OOM kill, PIDs limits, and CPU quota throttling.
- **Reproducible Benchmarking (`agentcontain bench`):** Gated Suites A (`lifecycle`), B (`overhead` incremental end-to-end verification cost), and C (`repeatability`), pure-Python R-7 statistics with `n >= 20` P95 gating, cleanup-failure circuit breaker, and CSV/JSON export.

### Known Unsupported / Deferred in `0.1.0`
- `mock_dns_blocked` (`AT-02` DNS resolution) remains `UNSUPPORTED` on unmodified `alpine:3.24.4` BusyBox (`strict_reference.yaml` reports honest `UNSUPPORTED`, `exit_code=3`).
- `docker_gvisor`, Kubernetes orchestration, native bare-metal AppArmor comparison, and CoreDNS bridge responder integration are deferred to future milestones.
