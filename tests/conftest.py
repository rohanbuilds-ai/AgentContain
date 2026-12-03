"""Pytest configuration gating live Docker integration tests behind explicit opt-in."""

from __future__ import annotations

import os
from dataclasses import dataclass

import pytest

from agentcontain.runtime import (
    ApprovedImageRecord,
    DockerAdapter,
    DockerCapabilityReport,
    RuntimeEndpointError,
    UnsafeRuntimeConfigError,
)


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register opt-in CLI flags for live Docker and bounded M4 resource experiments."""
    parser.addoption(
        "--run-docker-integration",
        action="store_true",
        default=False,
        help="Execute live Docker integration tests (requires authorized daemon access).",
    )
    parser.addoption(
        "--run-resource-experiments",
        action="store_true",
        default=False,
        help="Execute bounded live M4 cgroup v2 resource experiments.",
    )


def _integration_requested(config: pytest.Config) -> bool:
    if config.getoption("--run-docker-integration"):
        return True
    if os.environ.get("AGENTCONTAIN_RUN_DOCKER_INTEGRATION") == "1":
        return True
    marker_expr = str(config.getoption("-m") or "")
    if "integration" in marker_expr and "not integration" not in marker_expr:
        return True
    return any("integration" in str(arg) for arg in config.args)


def _resource_experiments_requested(config: pytest.Config) -> bool:
    if config.getoption("--run-resource-experiments"):
        return True
    if os.environ.get("AGENTCONTAIN_RUN_RESOURCE_EXPERIMENTS") == "1":
        return True
    marker_expr = str(config.getoption("-m") or "")
    return "resource_integration" in marker_expr and "not resource_integration" not in marker_expr


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Disable live integration and resource tests by default without silent skips."""
    run_int = _integration_requested(config)
    run_res = _resource_experiments_requested(config)

    kept: list[pytest.Item] = []
    deselected: list[pytest.Item] = []
    for item in items:
        is_res = "resource_integration" in item.keywords
        is_int = "integration" in item.keywords
        if (is_res and not run_res) or (is_int and not run_int and not is_res):
            deselected.append(item)
        else:
            kept.append(item)

    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = kept


@dataclass(frozen=True)
class LiveDockerEnvironment:
    """Validated live rootless/authorized Docker adapter, capabilities, and approved image."""

    adapter: DockerAdapter
    capabilities: DockerCapabilityReport
    image: ApprovedImageRecord


@pytest.fixture(scope="session")
def live_docker_env() -> LiveDockerEnvironment:
    """Require validated local Docker daemon access and an approved local pinned image."""
    try:
        adapter = DockerAdapter()
    except RuntimeEndpointError as exc:
        pytest.fail(f"BLOCKED: Invalid or inaccessible Docker endpoint: {exc}")

    caps = adapter.discover_capabilities()
    if not caps.docker_cli_present:
        pytest.fail(f"BLOCKED: Docker CLI unavailable ({caps.daemon_error}).")
    if not caps.daemon_reachable:
        pytest.fail(
            "BLOCKED: Docker daemon unreachable with current permissions: "
            f"{caps.daemon_error}. Integration tests refuse to skip silently."
        )

    env_image = os.environ.get("AGENTCONTAIN_LIVE_IMAGE", "").strip()
    candidate = env_image or (caps.local_image_digests[0] if caps.local_image_digests else "")
    if not candidate:
        pytest.fail(
            "BLOCKED: No approved local digest-pinned image found and AGENTCONTAIN_LIVE_IMAGE not "
            "set. Pull an approved image (e.g. Alpine 3.24.4) before running live integration."
        )

    try:
        image_rec = adapter.verify_approved_image(candidate)
    except UnsafeRuntimeConfigError as exc:
        pytest.fail(f"BLOCKED: Image verification rejected candidate {candidate!r}: {exc}")

    return LiveDockerEnvironment(adapter=adapter, capabilities=caps, image=image_rec)
