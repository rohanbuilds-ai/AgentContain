# Host-Side Evidence Collection & Epistemic Separation (`M2`)

**Status:** Implemented in `src/agentcontain/evidence/models.py` and `src/agentcontain/evidence/docker_collector.py`.

---

## 1. Five-Way Distinction in M2 Evidence

Every collected `EvidenceRecord` strictly separates:

1. **Expected Behavior (`expected_behavior`):** What the contract required for the check.
2. **Claimed Configuration (`claimed_config`):** Non-secret launch parameters passed to the runtime adapter.
3. **Observed Workload Behavior (`workload_observation`):** Untrusted stdout/stderr excerpt and container exit status (`source="workload_untrusted"`, `trusted=False`).
4. **Independent Host Evidence (`host_observations`):** Host-side observations bound via `TrustedHostCollector`:
   - `RUNTIME_INSPECT`: Docker inspect verification of `NetworkMode`, `ReadonlyRootfs`, `Memory`, `MemorySwap`, `PidsLimit`, `Privileged`, `CapDrop`, `User` (explicitly stating it verifies configuration, not kernel enforcement).
   - `FIXTURE_HASH`: Pre-run vs. post-run host SHA-256 and symlink absence checks (`Symbolic` / symlink tampering fails closed).
   - `LIFECYCLE_CLEANUP`: Post-removal host `docker ps -a` label check confirming `removed_confirmed`.
5. **Completeness, Limitations, and Residual Risk:** Explicit `missing_items`, `unreadable_items`, `collection_errors`, `capability_limitations`, and finite-test residual risk notes.

---

## 2. Collector Origin Binding & Secret Exclusion

- **No Self-Assigned Trust Labels:** `TrustedHostCollector` binds every `HostObservation` to `(collector_id, run_id, workload_id, check_id)` with an internal HMAC seal (`_collector_seal`), excluded from JSON output. Calling `HostObservation(...)` directly or deserializing untrusted JSON without collector origin fails `evaluate_check()` with `VerdictStatus.ERROR`.
- **Environment Variable & Secret Exclusion:** `DockerAdapter.inspect_workload()` never extracts or stores `Config.Env`. All stdout/stderr excerpts and summary strings pass through `redact_sensitive_text()` (`CANARY_*`, `Bearer ...`, `AKIA*`, `sk-*`, PEM headers).
- **Hash Integrity Scope:** `integrity_hash_sha256` records local SHA-256 integrity of observation metadata at collection time; it does **not** constitute external cryptographic signing or hardware attestation.
