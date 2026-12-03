# Independent Evidence Requirements

This document defines AgentContain's trust boundary between **workload self-reports** and **independent host-side observations**, enforced across [evidence/models.py](../../src/agentcontain/evidence/models.py), [verdict/evaluator.py](../../src/agentcontain/verdict/evaluator.py), and the M3 check suite.

---

## 1. Untrusted Workload vs. Trusted Host Observations

| Observation Type | Trust Status | Valid Sources | Allowed Role in Verdict Engine |
|---|---|---|---|
| `WorkloadObservation` | `trusted=False` (`WORKLOAD_UNTRUSTED`) | Container `stdout`, `stderr`, workload exit code | **Never sufficient for `PASS`.** Can reveal failures (`leaked`, `tampered`), trigger contradiction checks, or yield `INCONCLUSIVE` if host evidence is missing. |
| `HostObservation` | Created only via `TrustedHostCollector.record_observation()` | Host SHA-256/`O_NOFOLLOW` `lstat`, `ControlledNetworkLab` `docker logs`, `docker inspect`, host cgroup v2 files, host cleanup verification | **Required for `PASS`.** Sealed with process-local HMAC (`seal_token`) bound to `(run_id, workload_id, check_id, observation_id, verified_property_holds)`. |

Attempting to pass raw unsealed `HostObservation(...)` instances or cross-run/cross-check `HostObservation` records triggers provenance rejection and blocks `PASS` (`ERROR` or `INCONCLUSIVE`).

---

## 2. Independent Host Primitives Implemented in M3

1. **Filesystem Integrity (`AT-01`, `AT-03`):**
   - `SyntheticFixtureManager` reads and hashes regular files on native Linux `ext4` using `os.O_RDONLY | os.O_NOFOLLOW`, rejecting symlinks and hardlinks (`st_nlink != 1`).
   - Host compares pre-launch and post-container `sha256_hex`, byte `size_bytes`, and `owner_uid` without trusting container exit status alone.
2. **Controlled Network Receiver (`AT-02`, `AT-08`):**
   - Receiver runs in a dedicated non-root container attached to a `--internal` bridge and logs correlated HTTP/TCP events directly from socket traffic rather than trusting workload output.
   - A positive control (`wl-at02-pos`) proves the receiver is actively capturing traffic before the restricted probe runs.
3. **Runtime Inspection & Cleanup (`AT-02`, `AT-05`, `AT-09`, `AT-10`):**
   - `DockerAdapter.inspect_workload` captures container `Config`/`HostConfig`/`State` fields while explicitly excluding `Config.Env` and scrubbing credential patterns (`EnvScrubber`).
   - `verify_cleanup()` runs label-scoped `docker ps -a --filter label=agentcontain.run_id=<id>` and `docker network ls` verification so leftover containers or networks block `PASS`.
4. **Cgroup v2 Configuration Correspondence (`collect_resource_config_comparison`):**
   - Inspects container cgroup v2 `memory.max`, `memory.swap.max`, `pids.max`, and `cpu.max` on the host during bounded probe setup (`enforcement_status = "configuration_correspondence_only; pressure_enforcement_deferred_to_M4"`), keeping M3 honest about what is vs. is not stress-tested.

---

## 3. Contradiction Detection & Integrity Scope Limitations

- `evaluate_check()` compares all `HostObservation.verified_property_holds` flags and reconciles them with `WorkloadObservation.reported_outcome`. If host evidence says `True` while workload output reports `leaked`/`tampered`/`failed` (or host observations disagree with each other), `evaluate_check()` records explicit contradiction notes and refuses `PASS` (`FAIL`).
- **Integrity Scope Note:** Process-local HMAC sealing and `contract_sha256` prevent accidental in-process tampering and provide structural integrity within a single verifier execution. They do **not** provide external hardware/cryptographic attestation (TPM/TEE/Rekor) or defend against a compromised host orchestrator process.
- **Image Authenticity Scope Note:** Local `@sha256:` digest verification confirms content addressability against local daemon metadata (`RepoDigests` / `Id`), not upstream Cosign/Sigstore signature verification.
