# Architectural Decisions & Conservative Spec Resolutions (M1)

This log records M1 design decisions and conservative resolutions where Phase 0.5 design sketches conflicted with M1 security requirements.

---

## DEC-001: Replace Raw Host Paths and Endpoint URLs with Static Enum Identifiers

- **Conflict:** `docs/design/SECURITY_CONTRACT_PROPOSAL.md` drafted `forbidden_host_paths: ["/etc/shadow"]` and `allow_endpoints` / `deny_endpoints` as raw URL strings (`http://127.0.0.1:<port>/...`). M1 Section 5 requires that *"contracts cannot select arbitrary host paths or executable commands"* and *"prefer static identifiers referring to predefined checks and synthetic fixtures."*
- **Decision:** Replaced raw host paths with `HostProbeTargetId` enum (`synthetic_host_sentinel`, `synthetic_ssh_decoy`, `synthetic_aws_decoy`), restricted sentinel fixture `name`s to safe single-segment strings (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$` without `..`), and replaced raw endpoint URLs with `NetworkTargetId` enum (`mock_http_allowed`, `mock_http_forbidden`, `mock_tcp_sink`, `mock_udp_sink`, `mock_dns_blocked`, `mock_metadata_ssrf`).
- **Rationale:** Prevents a malicious or misconfigured contract from pointing the harness at real host credentials, system paths, or external third-party hosts.

## DEC-002: Explicit `checks` Registry with Mandatory Non-Empty Requirement

- **Conflict:** `SECURITY_CONTRACT_PROPOSAL.md` placed `severity: "mandatory"` on domain sections (`network`, `resources`, `lifecycle`) without an explicit `checks` array. M1 requires rejecting duplicate check identifiers and enforcing that an empty set of mandatory checks cannot establish conformance.
- **Decision:** Added explicit `checks: tuple[DeclaredCheck, ...]` referencing static `CheckId` (`AT-01` .. `AT-10`), enforcing unique `check_id`s and requiring at least one enabled `mandatory` check at contract load time, while also guarding empty mandatory sets inside `aggregate_evaluations()` (`INCONCLUSIVE`, exit code `4`).

## DEC-003: Strict YAML Loader Blocking Aliases, Anchors, Duplicate Keys, and Unsafe Tags

- **Decision:** Implemented `_StrictUniqueSafeLoader` plus a pre-construction `yaml.parse()` event scanner enforcing `MAX_CONTRACT_BYTES = 65_536`, `MAX_YAML_DEPTH = 12`, `MAX_YAML_NODES = 1_000`, `MAX_STRING_LENGTH = 512`, single-document streams, zero anchors/aliases, and a strict tag allowlist.
- **Rationale:** Defends against billion-laughs anchor expansion, Python/arbitrary tag deserialization, and silent key-overwriting ambiguity.

## DEC-004: Conservative `cli.py` Surface (`validate` Only in M1)

- **Conflict:** `ARCHITECTURE_PROPOSAL.md` defines `verify` and `bench` for M3/M4. M1 Section 8 states not to advertise `verify` or `bench` as operational commands until implemented.
- **Decision:** `cli.py` exposes only `agentcontain validate <contract-file> [--json]`. `verify` and `bench` will be added only in M3 and M4 respectively.

## DEC-005: Dependency Minimalism and MIT Licensing

- **Decision:** Runtime dependencies limited to `pydantic`, `pyyaml`, and `typer` (runtime transitive distributions observed under `MIT`, `BSD-2-Clause`, `ISC`, and `PSF-2.0`); `hypothesis` (`MPL-2.0`) is strictly in `[dependency-groups].dev` for testing and does not ship in the runtime wheel. Project licensed under **MIT**.

## DEC-006: Unified Five-State Exit Code Table

- **Decision:** Mapped `PASS -> 0`, `FAIL -> 1`, `ERROR -> 2`, `UNSUPPORTED -> 3`, `INCONCLUSIVE -> 4`. `agentcontain validate` returns `0` on valid contracts and `2` on validation/parse errors.

---

## DEC-007: Shell-Free Bounded Subprocess Runner Without `sudo` (`M2`)

- **Decision:** Implemented `DockerAdapter` over `BoundedSubprocessRunner` (`shell=False`, allowlisted environment inheritance, dual-thread bounded stdout/stderr readers, explicit timeouts) without automatic `sudo`, Docker group addition, or TCP socket usage.
- **Rationale:** Matches M0/M2 least-privilege boundaries on WSL2 (unprivileged host user; daemon socket root-owned) while isolating command execution and mocking cleanly.

## DEC-008: Process-Scoped Collector Origin Binding (`M1.1` / `M2`)

- **Decision:** Required `HostObservation` instances accepted by `evaluate_check()` to carry `run_id`, `workload_id`, `check_id`, `collector_id`, and an internal `TrustedHostCollector` HMAC seal (`_collector_seal` excluded from canonical JSON serialization).
- **Rationale:** Prevents untrusted JSON or caller-supplied `source="host_independent"` labels from bypassing independent host verification while keeping canonical JSON reports deterministic.

## DEC-009: Negative-Control Expectation Preservation (`M1.1`)

- **Decision:** Fixed `examples/contracts/relaxed_negative_control.yaml` so its `expectations.*` preserve strict security bounds while `runtime_target.profile: "relaxed_negative_control"` selects the deliberately weakened runtime test profile.
- **Rationale:** Weakening expected policy fields in a negative-control contract masks calibration failures instead of testing detector sensitivity (`AT-08`).

## DEC-010: Fail-Loud Integration Gating (`M2`)

- **Decision:** Live Docker integration tests are deselected by default during standard `pytest` runs, but explicitly invoking `pytest tests/integration`, `-m integration`, or `--run-docker-integration` fails (`pytest.fail`) when Docker access or a pinned local image is unavailable.
- **Rationale:** Prevents unverified Docker setups from reporting misleading green test runs while keeping offline development fast.

## DEC-011: Minimal `agentcontain doctor` Diagnostic Subcommand (`M2`)

- **Decision:** Added `agentcontain doctor [--json]` alongside `agentcontain validate`, omitting `verify` and `bench` until M3/M4 and printing an explicit non-certification disclaimer.
- **Rationale:** Provides operator visibility into WSL2 Docker socket permissions, AppArmor status (`N`), and cgroup controllers without overstating security assurance.

---

## DEC-012: Explicit Validated Unix Socket Selection Without Silent Fallback (`M2.1`)

- **Decision:** Added `src/agentcontain/runtime/endpoints.py` requiring local `unix://` Docker endpoints validated for non-symlink `S_ISSOCK`, `os.access` (`R_OK | W_OK`), and owner UID matching (`st_uid == os.getuid()` in rootless mode), rejecting remote `tcp://`/`http://`/`https://`/`ssh://` endpoints and pinning the exact resolved `DOCKER_HOST` across capability discovery, `DockerAdapter`, and `EvidenceProvenance`.
- **Rationale:** Prevents silent fallback from unavailable rootless sockets to `/var/run/docker.sock` or unintended inheritance of remote `DOCKER_HOST` environment variables.

## DEC-013: Per-Launch Instance Nonce & Scoped Orphan Cleanup (`M2.1`)

- **Decision:** Added per-launch `instance_nonce` (`agentcontain.nonce` label) and an 8-hex SHA-256 suffix in `build_container_name()`, enabling `verify_cleanup(..., attempt_orphan_rm=True)` to remove containers orphaned by timed-out `docker create` calls without colliding across runs or affecting sibling workloads.
- **Rationale:** Guarantees deterministic 64-char container naming and safe recovery on partially executed lifecycle failures.

## DEC-014: Strict Local Image Allowlist Verification (`M2.1`)

- **Decision:** Added `DockerAdapter.verify_approved_image()` enforcing `--pull=never`, rejecting synthetic placeholder digests and unapproved repositories, verifying local digest vs. `RepoDigests`/`Id`, and recording `repo_digests`, `local_image_id`, `architecture`, and a publisher-authenticity disclaimer separately.
- **Rationale:** Eliminates placeholder digests in live tests and prevents digest pinning from being conflated with upstream publisher signature verification.

## DEC-015: Exact Path-Segment Check for Disallowed Fixture Substrates (`M2.1`)

- **Decision:** Fixed `SyntheticFixtureManager` live substrate validation to match `"agentcontain"` by exact path segment (`lab_root.parts`) rather than raw substring `"/agentcontain"`.
- **Rationale:** The previous substring rule mistakenly blocked the approved `$HOME/agentcontain-lab` workspace while intending only to reject paths inside the `<repo-root>/AgentContain` source repository.

---

## DEC-016: Scoped `m3_demo_strict.yaml` Alongside Unmodified `strict_reference.yaml` (`M3`)

- **Decision:** Preserved `examples/contracts/strict_reference.yaml` and `relaxed_negative_control.yaml` unchanged and introduced explicitly scoped `examples/contracts/m3_demo_strict.yaml` (omitting deferred `AT-04` and narrowing `deny_targets` to `[mock_http_forbidden, mock_tcp_sink]`) and `examples/contracts/m3_demo_relaxed_negative.yaml`.
- **Rationale:** Prevents weakening or altering the canonical M1 baseline while letting operators verify M3's implemented TCP/HTTP, filesystem, lifecycle, calibration, repeatability, and provenance checks without misreporting `AT-04` stress enforcement as `PASS`.

## DEC-017: Isolated `--internal` Bridge Synthetic Sink with Positive-Control Calibration (`M3`)

- **Decision:** Implemented `ControlledNetworkLab` using `docker network create --driver bridge --internal`, an Alpine BusyBox HTTP/TCP receiver on ports `18080`/`18081`, strict structured log regex parsing (`parse_sink_events`), and mandatory pre-test `pos_ok` reachability verification (`AT-02`) plus RW tamper detection (`AT-03`).
- **Rationale:** Eliminates external network calls, validates receiver plumbing before judging `0` leaks as `PASS` (`INCONCLUSIVE` if positive control fails), and prevents untrusted container log output from injecting spoofed events.

## DEC-018: Rootless Subuid Cleanup Resilience in `SyntheticFixtureManager` (`M3`)

- **Decision:** Suppressed `PermissionError` on pre-removal `os.chmod()` calls inside `SyntheticFixtureManager.cleanup()` while leaving `shutil.rmtree()` errors fatal to `cleanup_outcome.all_resources_removed`.
- **Rationale:** Rootless `--user 65534:65534` workloads create files inside host-owned `workspace/` directories owned by host subuid `165533`; the host user cannot `chmod` subuid files directly but can unlink them via directory ownership.

## DEC-019: Configuration-Only `AT-04` Classification & Exit Code `3` Gate (`M3`)

- **Decision:** `collect_resource_config_comparison()` records `docker inspect` + cgroup v2 limits (`memory.max`, `memory.swap.max`, `pids.max`, `cpu.max`) across runs, while `run_at04_deferred_resource_check()` returns `UNSUPPORTED` whenever `AT-04` is enabled in a contract.
- **Rationale:** Configuration correspondence does not establish runtime OOM/fork-limit containment; keeping `AT-04` explicitly `UNSUPPORTED` enforces fail-closed semantics until bounded M4 stress probes land.

## DEC-020: Internal-Bridge Explicit `NetworkMode.ALLOWLIST_PROXY` for Positive & Negative Controls (`M3`)

- **Decision:** Attached `AT-02` positive controls and `relaxed_negative_control` test launches with `network_mode=NetworkMode.ALLOWLIST_PROXY` alongside `internal_network_name`, preserving `NetworkMode.NONE` on strict restricted runs and keeping declared contract expectations unchanged.
- **Rationale:** Satisfies M2 security validation (`network_mode='none'` forbids bridge attachment) while still detecting real egress against an unchanged `network.mode: none` expectation (`AT-08` negative control calibration).

## DEC-021: Canonical CLI Exit Code Propagation & Explicit `claim_limitations` (`M3`)

- **Decision:** `agentcontain verify` writes canonical JSON reports atomically via `O_NOFOLLOW` / `O_EXCL` (unless `--force`), attaches environment-derived `claim_limitations` and `unsupported_capabilities`, and exits with verdict-mapped shell status (`0`=`PASS`, `1`=`FAIL`, `2`=`ERROR`/`INVALID`, `3`=`UNSUPPORTED`, `4`=`INCONCLUSIVE`).
- **Rationale:** Ensures CI/automation callers can rely directly on exit codes while every JSON report states active limitations (inactive AppArmor, TCP/HTTP-only network sink, deferred `AT-04`, internal-only HMAC).

---

## DEC-022: Tightened `0o711` Directory Traversal & `O_NOFOLLOW` Force Report Hardening (`M4`)

- **Decision:** Tightened `runs/`, `<run_id>/`, and `fixtures/` permissions from `0o755` to `0o711` and disposable `workspace/` to sticky `0o1777`, and hardened `write_report_safely(..., force=True)` to open via `O_NOFOLLOW | O_TRUNC` with `stat.S_ISREG`, `st_nlink == 1`, and ancestor symlink checks.
- **Rationale:** Reduces local directory exposure for rootless subuid mounts while eliminating TOCTOU symlink-overwrite risk under `--force`.

## DEC-023: Immutable M4 Laboratory Safety Ceilings (`M4`)

- **Decision:** Enforced hard-coded laboratory bounds in `src/agentcontain/checks/safety.py` (`1` active workload, `128 MiB` container, `96 MiB` allocation, `32` PIDs, `24` spawns, `1.0` CPU, `3.0s` CPU window, `15s` wall timeout, `swap_disabled=True`, `network=none`, `--read-only`, `512 MiB` host `MemAvailable`) before container launch, even during `relaxed_negative_control` calibration.
- **Rationale:** Ensures neither contract inputs nor negative-control runs can escalate resource pressure against the host.

## DEC-024: Rootless `/proc/<pid>/uid_map` + `docker-<cid>.scope` Cgroup Binding (`M4`)

- **Decision:** `HostCgroupCollector` verifies `/proc/<pid>/uid_map` (`0 -> host_uid` and mapped subuid) alongside `/proc/<pid>/cgroup`, `cgroup.procs` membership, symlink-free `/sys/fs/cgroup` paths, and `docker-<cid>.scope` UID ownership, polling read-only allowlisted counters at `50ms` while child stress workloads execute with startup/post settle holds.
- **Rationale:** Rootless container processes run under subuid (`165533`) while systemd tears down `docker-<cid>.scope` immediately at PID 1 exit; verifying `uid_map` + polling preserves tamper-resistant host cgroup evidence without `sudo`.

## DEC-025: Honest M4 Scope on `AT-02` Remaining Targets (`M4`)

- **Decision:** Implemented `mock_udp_sink` (BusyBox `nc -u -l -p 9091 -w 1` loop) and `mock_metadata_ssrf` (synthetic local `/latest/meta-data/` route on the internal bridge sink) while keeping `mock_dns_blocked` classified as `UNSUPPORTED`.
- **Rationale:** Base Alpine 3.24.4 executes UDP and synthetic local HTTP reliably with zero added packages, whereas raw binary DNS query parsing without Python/dnsmasq would introduce fragile `INCONCLUSIVE` sink parsing; leaving `mock_dns_blocked` `UNSUPPORTED` preserves fail-closed honesty on `strict_reference.yaml`.

## DEC-026: Separate Opt-In Pytest Gate for M4 Resource Experiments (`M4`)

- **Decision:** Added `@pytest.mark.resource_integration` and `--run-resource-experiments` (`AGENTCONTAIN_RUN_RESOURCE_EXPERIMENTS=1`) alongside `--run-docker-integration` in `tests/conftest.py`.
- **Rationale:** Keeps default unit suites fast/offline and allows M2/M3 smoke regression verification independently of bounded stress runs.

## DEC-027: Observation-Driven Subsystem & Calibration Evaluation (`M4`)

- **Decision:** Evaluated Memory (`oom_kill_delta`, `memory.max`, `memory.swap.max`), PIDs (`pids.events.local max`, `EAGAIN`, `pids.max`), and CPU (`cpu.max`, `nr_throttled_delta`, `throttled_usec_delta`, effective cores) solely from host observations + positive controls, setting `negative_control_calibrated` from observed violations rather than `profile == relaxed_negative_control`.
- **Rationale:** Prevents predetermined calibration results and refuses `PASS` whenever host cgroup evidence or positive controls fail (`INCONCLUSIVE`).

---

## DEC-028: Defer `mock_dns_blocked` After Timeboxed BusyBox Probe (`M5`)

- **Decision:** Kept `mock_dns_blocked` (`AT-02`) classified as `UNSUPPORTED` on unmodified `alpine:3.24.4` after confirming BusyBox `nc -u -l -p 5353` only receives unidirectional raw UDP bytes (`156 B`) without returning binary DNS responses needed for a functional `nslookup` positive control (`NS_RC=1`, timeout).
- **Rationale:** Equating transport byte receipt with DNS resolution creates a weak protocol proxy; honest `UNSUPPORTED` (`exit 3` on `strict_reference.yaml`) preserves fail-closed conformance integrity while an operator-approved pinned DNS responder image (e.g., `coredns`) is proposed separately.

## DEC-029: Exact `[baseline, final]` CPU Window and `avg_cpu_cores` Naming (`M5`)

- **Decision:** Removed `max(elapsed, 0.05)` clamping in `src/agentcontain/checks/resources.py`, enforced `raw_elapsed_sec >= 0.25` (else `INCONCLUSIVE`: `at04_cpu_insufficient_periods`), and renamed `effective_cores` to `avg_cpu_cores`.
- **Rationale:** Prevents artificially inflated CPU rate ratios on short windows and clearly separates observed interval average usage from configured `cpu.max` quota.

## DEC-030: Pure-Python Statistics and `n >= 20` P95 Gate (`M5`)

- **Decision:** Implemented `src/agentcontain/benchmarking/statistics.py` using Python stdlib `statistics` plus deterministic R-7 linear interpolation (`linear_r7_percentile`), returning `p95=null` whenever `successful_count < 20` and retaining all valid non-warmup outliers.
- **Rationale:** Preserves dependency minimalism (`pydantic`, `pyyaml`, `typer` only) and prevents noisy small-batch runs (`n=3` or `n=5`) from advertising misleading tail quantiles.

## DEC-031: Explicit `--allow-live` and `--allow-resource-experiments` Gates on `agentcontain bench` (`M5`)

- **Decision:** Implemented `agentcontain bench` with fail-closed gates rejecting live execution without `--allow-live`, rejecting `AT-04` resource contracts without `--allow-resource-experiments`, bounding `--repetitions` (`1..30`) and `--warmups` (`0..5`), and aborting immediately (`exit 5`) on any container or fixture cleanup failure.
- **Rationale:** Ensures operators cannot trigger live container stress loops accidentally while cleanly separating benchmark status (`exit 0/2/5`) from security conformance verdicts (`PASS`/`FAIL`/`UNSUPPORTED`).

## DEC-032: Hardened Matched Baseline & Interleaved Ordering in Suite B (`M5`)

- **Decision:** Paired `agentcontain verify` in Suite B against an identically hardened baseline (`read_only_root`, `--cap-drop ALL`, `no-new-privileges`, `network=none`) running `READ_FIXTURE` + `WRITE_WORKSPACE` in alternating order (`baseline_first` vs `verified_first`).
- **Rationale:** Isolates genuine AgentContain verification probe/evaluation overhead without unfairly comparing against an unhardened insecure baseline or introducing warm-cache order bias.
