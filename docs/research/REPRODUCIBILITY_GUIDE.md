# AgentContain Reproducibility Guide

Follow these steps to reproduce all M5 offline tests, gated live Docker integration tests, and benchmark campaigns on `Ubuntu-24.04` (WSL2 or native Linux) with local rootless Docker.

---

## 1. Prerequisites Verification

```bash
export UV_PROJECT_ENVIRONMENT="$HOME/agentcontain-lab/.venv"
export AGENTCONTAIN_LIVE_IMAGE="alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
cd <path-to-AgentContain>

# Check host memory/disk/cgroup controllers and local rootless Docker
free -m
cat /sys/fs/cgroup/cgroup.controllers
docker --context rootless info --format '{{.ServerVersion}}|{{.CgroupDriver}}|{{.CgroupVersion}}|{{.SecurityOptions}}'
docker --context rootless image inspect "$AGENTCONTAIN_LIVE_IMAGE" --format '{{.Id}}|{{.Architecture}}|{{.Os}}'

# Verify non-certifying runtime doctor
uv sync --locked
uv run --locked agentcontain doctor --json
```

---

## 2. Offline & Gated Live Test Suites

```bash
# Static checks + offline unit/property tests
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy src/agentcontain
uv run --locked pytest -v

# Gated live M2/M3/M5 Docker integration tests (excludes stress probes)
uv run --locked pytest -v --run-docker-integration

# Gated full integration + M4 bounded resource stress tests
uv run --locked pytest -v -s --run-docker-integration --run-resource-experiments
```

---

## 3. Reproducing the M5 Benchmark Campaign

Note: All `agentcontain bench` commands require `--allow-live`. Resource-pressure repeatability (`AT-04`) additionally requires `--allow-resource-experiments`.

```bash
# Suite A: Lifecycle Phase Breakdown (warmups=2, repetitions=20)
uv run --locked agentcontain bench examples/contracts/m3_demo_strict.yaml \
  --suite lifecycle --warmups 2 --repetitions 20 --allow-live \
  --output benchmarks/results/suite_a_lifecycle.json \
  --csv-output benchmarks/summaries/suite_a_lifecycle.csv --force

# Suite B: Interleaved Incremental End-to-End Verification Cost (warmups=1, repetitions=15)
uv run --locked agentcontain bench examples/contracts/m3_demo_strict.yaml \
  --suite overhead --warmups 1 --repetitions 15 --allow-live \
  --output benchmarks/results/suite_b_overhead.json \
  --csv-output benchmarks/summaries/suite_b_overhead.csv --force

# Suite C1: M3 Strict & Relaxed Negative Repeatability (repetitions=5 each)
uv run --locked agentcontain bench examples/contracts/m3_demo_strict.yaml \
  --suite repeatability --warmups 0 --repetitions 5 --allow-live \
  --output benchmarks/results/suite_c_m3_strict_repeatability.json \
  --csv-output benchmarks/summaries/suite_c_m3_strict_repeatability.csv --force

uv run --locked agentcontain bench examples/contracts/m3_demo_relaxed_negative.yaml \
  --suite repeatability --warmups 0 --repetitions 5 --allow-live \
  --output benchmarks/results/suite_c_m3_relaxed_repeatability.json \
  --csv-output benchmarks/summaries/suite_c_m3_relaxed_repeatability.csv --force

# Suite C2: Gated M4 Bounded Resource Repeatability (repetitions=3 each)
uv run --locked agentcontain bench examples/contracts/m4_demo_strict.yaml \
  --suite repeatability --warmups 0 --repetitions 3 --allow-live \
  --allow-resource-experiments \
  --output benchmarks/results/suite_c_m4_strict_repeatability.json \
  --csv-output benchmarks/summaries/suite_c_m4_strict_repeatability.csv --force

uv run --locked agentcontain bench examples/contracts/m4_demo_relaxed_negative.yaml \
  --suite repeatability --warmups 0 --repetitions 3 --allow-live \
  --allow-resource-experiments \
  --output benchmarks/results/suite_c_m4_relaxed_repeatability.json \
  --csv-output benchmarks/summaries/suite_c_m4_relaxed_repeatability.csv --force

# Honest strict_reference check (exit 3 due to deferred mock_dns_blocked)
uv run --locked agentcontain verify examples/contracts/strict_reference.yaml \
  --image "$AGENTCONTAIN_LIVE_IMAGE" \
  --output benchmarks/results/strict_reference_live_verify.json --force
```

---

## 4. Post-Run Resource Cleanup Verification

```bash
docker --context rootless ps -a --filter label=agentcontain.managed=true
docker --context rootless network ls --filter label=agentcontain.managed=true
ls -la "$HOME/agentcontain-lab/runs"
```
Expected result: `0` leftover containers, `0` leftover networks, and empty `$HOME/agentcontain-lab/runs`.
