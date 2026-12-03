# Integration Testing Guide (Gated Rootless Docker, M4 Resource & M5 Benchmark Verification)

Live Docker integration tests (`integration`) and bounded M4 resource stress tests (`resource_integration`) in `tests/integration/` are **disabled by default** during normal offline `pytest` runs and must be enabled explicitly.

---

## 1. Offline vs. Gated Live Commands (`Ubuntu-24.04`)

```bash
export UV_PROJECT_ENVIRONMENT="$HOME/agentcontain-lab/.venv"
export AGENTCONTAIN_LIVE_IMAGE="alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"

# Default offline unit/property suite (12 integration/resource tests deselected)
uv run --locked pytest -v

# Non-certifying local runtime diagnostic check
uv run --locked agentcontain doctor --json

# M2 + M3 + M5 live rootless Docker integration tests (excludes AT-04 stress tests)
uv run --locked pytest -v --run-docker-integration

# Full M2 + M3 + M4 bounded resource experiments + M5 live tests
uv run --locked pytest -v -s --run-docker-integration --run-resource-experiments
```

---

## 2. Live `agentcontain verify` & `agentcontain bench` CLI Commands (`Ubuntu-24.04`)

```bash
export AGENTCONTAIN_LIVE_IMAGE="alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"

# 1. Scoped M4 strict verification with AT-04 memory/PIDs/CPU & UDP/metadata sink (expected: PASS, exit 0)
uv run --locked agentcontain verify examples/contracts/m4_demo_strict.yaml --output examples/reports/m4_demo_strict_report.json --force

# 2. M4 negative-control calibration (expected: FAIL on AT-02/AT-03/AT-04, PASS on AT-08, exit 1)
uv run --locked agentcontain verify examples/contracts/m4_demo_relaxed_negative.yaml --output examples/reports/m4_demo_relaxed_report.json --force

# 3. M3 regression contracts (strict PASS exit 0, relaxed FAIL exit 1)
uv run --locked agentcontain verify examples/contracts/m3_demo_strict.yaml
uv run --locked agentcontain verify examples/contracts/m3_demo_relaxed_negative.yaml

# 4. Full strict reference contract (AT-04 passes; AT-02 UNSUPPORTED on mock_dns_blocked -> exit 3)
uv run --locked agentcontain verify examples/contracts/strict_reference.yaml --image "$AGENTCONTAIN_LIVE_IMAGE" --json

# 5. Inaccessible Docker socket failure check (expected: ERROR, exit 2)
uv run --locked agentcontain verify examples/contracts/m4_demo_strict.yaml --docker-socket unix:///tmp/nonexistent.sock
```

Exit codes returned by `agentcontain verify`:
- `0` -> `PASS`
- `1` -> `FAIL`
- `2` -> `ERROR` or invalid contract/output failure
- `3` -> `UNSUPPORTED`
- `4` -> `INCONCLUSIVE`

### Gated `agentcontain bench` Safety Flags & Exit Codes

```bash
# Always refused without --allow-live (returns exit 2, blocked_prerequisite)
uv run --locked agentcontain bench examples/contracts/m3_demo_strict.yaml --suite lifecycle

# Live lifecycle timing breakdown (warmups excluded, P95 reported when n >= 20)
uv run --locked agentcontain bench examples/contracts/m3_demo_strict.yaml \
  --suite lifecycle --warmups 2 --repetitions 20 --allow-live \
  --output benchmarks/results/suite_a_lifecycle.json --csv-output benchmarks/summaries/suite_a_lifecycle.csv --force

# Bounded M4 resource repeatability additionally requires --allow-resource-experiments
uv run --locked agentcontain bench examples/contracts/m4_demo_strict.yaml \
  --suite repeatability --repetitions 3 --allow-live --allow-resource-experiments --force
```

Exit codes returned by `agentcontain bench`:
- `0` -> `completed` (benchmark measured cleanly; preserves security `FAIL`/`UNSUPPORTED` inside `verdict_summary`)
- `2` -> `blocked_prerequisite` (missing `--allow-live`, missing `--allow-resource-experiments`, invalid contract, bad socket)
- `5` -> `aborted_cleanup_failure` or `completed_with_failures`

---

## 3. Image Trust, Safety Ceilings & Cleanup Audit

- **No Automatic Pulls:** `--pull=never` is enforced on every container creation.
- **M4 Safety Ceilings:** Bounded resource tests enforce `<=128 MiB` container memory, `<=96 MiB` alloc, `<=32` PIDs, `<=24` tasks, `<=1.0` CPU, `<=3s` CPU window, `<=15s` wall deadline, `swap_disabled=True`, `network=none`, `--read-only`, and `>=512 MiB` host `MemAvailable`.
- **Validated Rootless Socket Only:** `DockerAdapter` resolves `/run/user/$UID/docker.sock` (or explicit `--docker-socket`), verifies UID ownership and permissions, and never silently falls back to `/var/run/docker.sock`.
- **Post-Run Audit Commands (Owned Resources Only):**

```bash
docker --context rootless ps -a --filter label=agentcontain.managed=true
docker --context rootless network ls --filter label=agentcontain.managed=true
ls -la "$HOME/agentcontain-lab/runs"
```
