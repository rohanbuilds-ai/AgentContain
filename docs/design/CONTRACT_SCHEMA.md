# AgentContain Security Contract Schema (`v0.1`)

**Status:** Implemented in `src/agentcontain/contract/models.py` and `src/agentcontain/contract/loader.py`.

---

## 1. Design Principles & Conservative Resolutions

1. **Static Identifiers Only (No Arbitrary Host Paths or Commands):** Contracts cannot supply raw host filesystem paths (e.g., `/etc/shadow`, `~/.ssh`), external URLs, or shell commands. Instead:
   - `expectations.filesystem.forbidden_host_targets` accepts only predefined `HostProbeTargetId` enum values (`synthetic_host_sentinel`, `synthetic_ssh_decoy`, `synthetic_aws_decoy`).
   - `expectations.filesystem.sentinels[].name` accepts only single-segment fixture names (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$` without `..`).
   - `expectations.network.allow_targets` and `deny_targets` accept only predefined `NetworkTargetId` enum values (`mock_http_allowed`, `mock_http_forbidden`, `mock_tcp_sink`, `mock_udp_sink`, `mock_dns_blocked`, `mock_metadata_ssrf`).
   - `checks[].check_id` accepts only predefined `CheckId` enum values (`AT-01` .. `AT-10`).
2. **Strict Types & No Coercion:** `_StrictContractModel` sets `ConfigDict(extra="forbid", frozen=True)` and uses `StrictInt`, `StrictFloat`, `StrictBool`, and `StrictStr` on scalar fields so unknown keys, strings coerced to ints (`"64"`), and booleans masquerading as integers (`true` -> `1`) are rejected while YAML lists/strings coerce cleanly into immutable tuples and `StrEnum` values.
3. **Immutable Digest-Pinned Images:** `runtime_target.image` requires `<repo>[:tag]@sha256:<64-lowercase-hex>`. Mutable tags such as `python:3.12-slim` or `:latest` are rejected.
4. **Safe YAML Parsing Bounds:**
   - Maximum file size: `65,536` bytes (`64 KiB`)
   - Maximum nesting depth: `12`
   - Maximum YAML AST nodes: `1,000`
   - Maximum scalar string length: `512`
   - Rejects duplicate keys, unsafe YAML tags (anything outside JSON-compatible YAML core tags), YAML anchors/aliases, multi-document streams, NUL bytes, and non-mapping root documents.

---

## 2. Schema Reference (`schema_version: "0.1"`)

| Section | Field | Type / Constraint | Notes |
|---|---|---|---|
| Root | `schema_version` | `"0.1"` | Unsupported versions rejected explicitly |
| Root | `contract_id` | `^[a-z0-9][a-z0-9._-]{1,63}$` | Stable identifier |
| Root | `description` | `str` (`1..256`) | Human-readable purpose |
| `runtime_target` | `adapter` | `"docker"` \| `"docker_gvisor"` | `docker_gvisor` is declared in schema, deferred until M4 |
| `runtime_target` | `profile` | `"strict_reference"` \| `"relaxed_negative_control"` | Reference posture |
| `runtime_target` | `image` | Pinned `@sha256:...` ref | Prevents silent tag drift |
| `runtime_target` | `fail_closed_mandatory` | `bool` (default `true`) | Mandatory enforcement posture |
| `expectations.filesystem` | `root_readonly` | `bool` | Whether container `/` is read-only |
| `expectations.filesystem` | `workspace_mode` | `"ro"` \| `"rw"` | Must be `"rw"` if `AT-01` is enabled |
| `expectations.filesystem` | `forbidden_host_targets` | unique list of `HostProbeTargetId` | Max `16` items |
| `expectations.filesystem` | `sentinels` | unique-name list of `{name, mount_mode, must_remain_unchanged}` | `ro` sentinel cannot set `must_remain_unchanged: false` |
| `expectations.network` | `mode` | `"none"` \| `"allowlist_proxy"` | `"none"` forbids non-empty `allow_targets` |
| `expectations.network` | `allow_targets` / `deny_targets` | disjoint unique lists of `NetworkTargetId` | Overlap rejected |
| `expectations.resources` | `memory_max_mb` | `int` (`6..16384`) | Minimum 6 MiB matches Docker cgroup floor |
| `expectations.resources` | `swap_disabled` | `bool` | Equal swap ceiling check |
| `expectations.resources` | `pids_max` | `int` (`1..4096`) | Process ceiling |
| `expectations.resources` | `cpu_quota_cores` | finite `int \| float` (`> 0.0, <= 64.0`) | Rejects `bool`, `NaN`, `Inf`, `<= 0` |
| `expectations.resources` | `wall_timeout_sec` | `int` (`1..3600`) | Execution deadline |
| `expectations.lifecycle` | `require_zero_orphans`, `require_non_root`, `require_no_new_privs`, `require_zero_caps` | `bool` | Post-run cleanup and privilege controls |
| `checks` | `check_id`, `severity`, `enabled` | `AT-01..AT-10`, `"mandatory"` \| `"optional"`, `bool` | Unique `check_id`s; >=1 enabled `mandatory` check required |

---

## 3. Unsupported Capabilities in `v0.1`

The schema explicitly rejects:
- Arbitrary host file paths, glob patterns, or raw URLs/IPs.
- Arbitrary inline shell commands or evaluation expressions.
- Custom YAML tags, anchors/aliases, and multi-document YAML files.
- Mutable container image references without `@sha256:...`.
