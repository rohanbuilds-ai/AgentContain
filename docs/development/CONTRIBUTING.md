# Contributing to AgentContain

Thank you for contributing to AgentContain. Because AgentContain evaluates security boundaries, contributions follow strict correctness and safety discipline.

## Development Setup

```bash
# Synchronize pinned environment (Python 3.12 or 3.13)
uv sync --locked
```

## Required Quality Gates

Every pull request must pass all checks below with zero warnings or skipped security assertions:

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src/agentcontain
uv run pytest -v
uv run agentcontain validate examples/contracts/strict_reference.yaml
uv run agentcontain validate examples/contracts/relaxed_negative_control.yaml
```

## Security & Scope Guidelines

1. **No Arbitrary Execution in Contracts:** Never add features that evaluate expressions, expand shell strings, or accept unvalidated host filesystem paths in YAML contracts.
2. **Preserve Trust Separation:** Never treat workload-emitted stdout/exit codes as sufficient proof of containment without independent host-side observations.
3. **Never Mask Failures:** `UNSUPPORTED`, `ERROR`, and `INCONCLUSIVE` on mandatory checks must always block conformance (`exit_code != 0`).
4. **Synthetic Data Only:** All tests and fixtures must use synthetic data and disposable directories—never real user credentials or third-party endpoints.
5. **Update Lockfile Intentionally:** Keep runtime dependencies minimal and permissive-licensed; regenerate `uv.lock` via `uv lock` when dependencies change.
