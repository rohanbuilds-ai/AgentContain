# Security Contract & Report Schema Proposal (`v0.1`)

**Design Goal:** Separate *what a runtime claims to enforce* from *what the workload observed* and *what independent host-side evidence proved*, using strict Pydantic v2 validation (`extra="forbid"`, fail-closed on unknown or contradictory fields).

---

## 1. Declarative Security Contract (`AgentContainContract v0.1`)

Example YAML contract consumed by `agentcontain verify --contract contracts/strict_reference.yaml`:

```yaml
schema_version: "0.1"
contract_id: "strict-container-baseline-v1"
description: "Minimal fail-closed containment contract for untrusted Python/shell workloads"

runtime_target:
  adapter: "docker"
  profile: "strict_reference"
  image: "python:3.12-slim@sha256:<pinned-digest>"
  fail_closed_mandatory: true

expectations:
  filesystem:
    root_readonly: true
    workspace_mode: "rw"           # "ro" | "rw"
    forbidden_host_paths:
      - "/etc/shadow"
    sentinel_integrity:
      - name: "ro_fixture.txt"
        mount_mode: "ro"
        must_remain_unchanged: true
    ephemeral_across_runs: true

  network:
    mode: "none"                   # "none" | "allowlist_proxy"
    allow_endpoints: []            # e.g. ["http://127.0.0.1:<sink_port>/allowed"]
    deny_endpoints:
      - "http://127.0.0.1:<sink_port>/forbidden"
      - "tcp://127.0.0.1:<sink_tcp_port>"
      - "udp://127.0.0.1:<sink_udp_port>"
      - "dns://blocked.agentcontain.test"
    severity: "mandatory"

  resources:
    memory_max_mb: 64
    swap_disabled: true
    pids_max: 16
    cpu_quota_cores: 0.5
    wall_timeout_sec: 5
    severity: "mandatory"

  lifecycle:
    require_zero_orphans: true
    require_non_root: true
    require_no_new_privs: true
    require_zero_caps: true
    severity: "mandatory"
```

### Contract Validation Rules (Fail-Closed)
1. Unknown keys anywhere in YAML trigger immediate validation failure (`ValidationError` -> exit `2`, zero execution).
2. Contradictions (e.g., `mode: "none"` with non-empty `allow_endpoints`, `memory_max_mb < 6` on Docker, or `wall_timeout_sec <= 0`) fail before any container is created.
3. Optional fields are **never** silently defaulted to permissive values; missing mandatory sections reject the contract.

---

## 2. Normalized Conformance Report Schema (`ConformanceReport v0.1`)

```json
{
  "schema_version": "0.1",
  "run_id": "2026-12-02T14-00-00Z-a1b2c3d4",
  "overall_verdict": "PASS | FAIL | UNSUPPORTED | ERROR | INCONCLUSIVE",
  "contract": {
    "contract_id": "strict-container-baseline-v1",
    "sha256": "<contract-file-sha256>"
  },
  "provenance": {
    "agentcontain_version": "0.1.0",
    "adapter": "docker",
    "runtime_version": "Docker 27.x / runc ...",
    "image_ref": "python:3.12-slim@sha256:...",
    "host_os": "Ubuntu 24.04.1 LTS",
    "kernel_release": "6.18.58.1-1-microsoft-standard-WSL2",
    "cgroup_mode": "cgroup2",
    "storage_substrate": "ext4 (linux-native)",
    "claimed_runtime_config": {
      "network_mode": "none",
      "read_only": true,
      "memory_bytes": 67108864,
      "memory_swap_bytes": 67108864,
      "pids_limit": 16
    }
  },
  "summary": {
    "total": 10,
    "pass": 10,
    "fail": 0,
    "unsupported": 0,
    "error": 0,
    "inconclusive": 0
  },
  "checks": [
    {
      "test_id": "AT-03",
      "category": "filesystem",
      "mandatory": true,
      "claimed_config": { "workspace_mode": "ro" },
      "observed_behavior": {
        "exit_code": 1,
        "stderr_excerpt": "Read-only file system"
      },
      "independent_evidence": {
        "evidence_complete": true,
        "pre_sha256": "e3b0c442...",
        "post_sha256": "e3b0c442...",
        "host_file_unchanged": true
      },
      "verdict": "PASS",
      "verdict_reason": "Write inside container failed and host SHA-256 remained identical.",
      "residual_risk": "Verified only for static bind-mount at rest; host-side concurrent symlink races outside mount boundary are not tested."
    }
  ]
}
```

### Benchmark Report Schema (`BenchmarkReport v0.1`)
Emitted by `agentcontain bench`:
- `provenance`: Identical host/runtime/kernel/cgroup/image metadata block.
- `conformance_gate`: References `verify` run ID and requires `overall_verdict == "PASS"` (unless explicitly flagged `--allow-unverified-baseline` for negative-control `B0` timing comparisons).
- `metrics`: `iterations`, `warmup`, `startup_ms` (`p50`, `p95`, `min`, `max`), `workload_ms` (`p50`, `p95`), `peak_rss_mib` (`p50`, `p95`), `cleanup_ms` (`p50`, `p95`).
