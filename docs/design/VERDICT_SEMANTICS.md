# Verdict Semantics & CLI Exit-Code Specification (`v0.1`)

**Status:** Implemented in `src/agentcontain/verdict/evaluator.py`.

---

## 1. Five-State Per-Check Verdicts

| Verdict | Meaning | Required Conditions |
|---|---|---|
| **`PASS`** | Expected behavior was observed and independent host evidence confirms it. | `collection_errors` empty, `capability_limitations` empty, `completeness.is_complete == True`, `len(host_observations) >= 1`, `contradictions` empty, and **all** `host_observations` have `verified_property_holds == True`. |
| **`FAIL`** | A declared security property was demonstrably violated. | No collection errors or capability limitations, completeness is true, `host_observations` non-empty, and at least one `HostObservation` reports `verified_property_holds == False`. |
| **`UNSUPPORTED`** | The runtime or host environment cannot evaluate the requested property. | `capability_limitations` non-empty (and no prior collection error). |
| **`ERROR`** | Execution, adapter wiring, or evidence collection failed. | Mismatched `check_id` or `collection_errors` non-empty. |
| **`INCONCLUSIVE`** | Available evidence cannot establish whether the property holds. | `completeness.is_complete == False`, zero `host_observations` (e.g., workload self-report only), or non-empty `contradictions` while host checks appear positive. |

### Core Epistemic Invariants
1. **Workload self-reports are untrusted (`trusted=False`):** A check with only `WorkloadObservation` and zero `HostObservation` entries **always** evaluates to `INCONCLUSIVE`, never `PASS`.
2. **Missing evidence never passes:** `is_complete=False` **always** evaluates to `INCONCLUSIVE`.
3. **Unsupported != Pass:** Missing kernel/runtime features produce `UNSUPPORTED` and block mandatory gates.

---

## 2. Deterministic Aggregate Gate & CLI Exit Codes

Aggregation evaluates all **mandatory** (`severity == "mandatory"`) check evaluations in strict priority order:

| Priority | Condition Over Mandatory Checks | Aggregate `overall_verdict` | CLI Exit Code |
|---|---|---|---|
| 0 | `mandatory_total == 0` (empty mandatory check set) | **`INCONCLUSIVE`** | **`4`** |
| 1 | Any mandatory check is `FAIL` | **`FAIL`** | **`1`** |
| 2 | Else any mandatory check is `ERROR` | **`ERROR`** | **`2`** |
| 3 | Else any mandatory check is `UNSUPPORTED` | **`UNSUPPORTED`** | **`3`** |
| 4 | Else any mandatory check is `INCONCLUSIVE` | **`INCONCLUSIVE`** | **`4`** |
| 5 | Else (`mandatory_total >= 1` and all are `PASS`) | **`PASS`** | **`0`** |

### Optional Checks Rule
Checks with `severity == "optional"` are recorded in `summary` counts and listed in `optional_non_passing` when non-`PASS`. They **never** suppress mandatory non-passing checks and **never** rescue an empty mandatory check set into `PASS`.

### `agentcontain validate` Exit Codes (M1)
- `0`: Contract file parsed cleanly and passed all strict schema and cross-field consistency checks.
- `2`: File missing/unreadable, unsafe/malformed YAML, unsupported schema version, or validation failure (aligned with `ERROR` exit code `2`).
