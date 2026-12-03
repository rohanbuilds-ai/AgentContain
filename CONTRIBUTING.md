# Contributing to AgentContain

Contributions that improve deterministic conformance checking, independent host observation integrity, portability, and documentation clarity are welcome.

## Ground Rules

1. **Maintain Fail-Closed Conformance Semantics:** Never treat workload self-reports as sufficient (`HostObservation` required), never turn `UNSUPPORTED`/`INCONCLUSIVE` into `PASS`, and never weaken `examples/contracts/strict_reference.yaml`.
2. **Safety First:** Keep all tests strictly bounded, use synthetic fixtures/targets only, never pull external images automatically during tests (`--pull=never`), and never add remote network targets or `sudo` calls.
3. **Minimal Dependencies:** Avoid introducing heavyweight runtime dependencies beyond `pydantic`, `pyyaml`, and `typer` unless justified cleanly.

## Development Setup (`uv`, Python 3.12 / 3.13)

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run mypy src/agentcontain
uv run pytest -v
```

On Linux (`Ubuntu-24.04`) with local rootless Docker (`alpine:3.24.4` pulled manually and `AGENTCONTAIN_LIVE_IMAGE` set):

```bash
export UV_PROJECT_ENVIRONMENT="$HOME/agentcontain-lab/.venv"
export AGENTCONTAIN_LIVE_IMAGE="alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
uv run --locked pytest -v --run-docker-integration
uv run --locked pytest -v --run-docker-integration --run-resource-experiments
```

## Pull Request Checklist

- All offline quality gates (`ruff check`, `ruff format --check`, `mypy`, offline `pytest`) pass.
- New checks or fixes include targeted regression tests and preserve symlink/`O_NOFOLLOW`/cleanup guarantees.
- Documentation avoids personal paths, local machine identifiers, and overclaimed guarantees.
