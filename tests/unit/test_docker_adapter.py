"""Unit tests for DockerAdapter using mocked subprocess responses (not live containment)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from agentcontain.contract.models import MountMode, NetworkMode, ProfileName
from agentcontain.runtime import (
    DockerAdapter,
    LifecycleTransitionError,
    MountBinding,
    TrackedWorkload,
    UnsafeRuntimeConfigError,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
    assert_safe_docker_args,
    discover_docker_capabilities,
    execute_workload_lifecycle,
    validate_lifecycle_transition,
)
from agentcontain.runtime.subprocess_runner import SubprocessResult
from agentcontain.workloads import WorkloadId, build_trusted_workload

PINNED_TEST_IMAGE = (
    "alpine:3.24.4@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)


class FakeCommandRunner:
    """Deterministic mocked CommandRunner recording invocations (mocked only)."""

    def __init__(self, handlers: dict[str, list[SubprocessResult]] | None = None) -> None:
        self.calls: list[tuple[str, ...]] = []
        self._handlers = handlers or {}

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_sec: float = 10.0,
        max_output_bytes: int = 65_536,
        extra_env: Mapping[str, str] | None = None,
    ) -> SubprocessResult:
        _ = (timeout_sec, max_output_bytes, extra_env)
        argv = tuple(args)
        self.calls.append(argv)
        subcmd = argv[1] if len(argv) > 1 else ""
        queue = self._handlers.get(subcmd)
        if queue:
            return queue.pop(0)
        return SubprocessResult(
            args=argv,
            exit_code=0,
            stdout="",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=False,
            timed_out=False,
            duration_ms=1.0,
        )


def _sample_request(
    *,
    profile: ProfileName = ProfileName.STRICT_REFERENCE,
    read_only_root: bool = True,
    network_mode: NetworkMode = NetworkMode.NONE,
    swap_disabled: bool = True,
    container_user: str = "65534:65534",
    drop_all_caps: bool = True,
    no_new_privs: bool = True,
    mounts: tuple[MountBinding, ...] = (),
) -> WorkloadLaunchRequest:
    spec = build_trusted_workload(WorkloadId.PRINT_MARKER)
    return WorkloadLaunchRequest(
        run_id="run-m2-01",
        workload_id=spec.workload_id,
        workload_instance_id="wl-01",
        image_ref=PINNED_TEST_IMAGE,
        profile=profile,
        command=spec.command,
        mounts=mounts,
        memory_max_mb=64,
        swap_disabled=swap_disabled,
        pids_max=16,
        cpu_quota_cores=0.5,
        wall_timeout_sec=5,
        read_only_root=read_only_root,
        network_mode=network_mode,
        container_user=container_user,
        drop_all_caps=drop_all_caps,
        no_new_privs=no_new_privs,
    )


def _inspect_payload(*, exit_code: int = 0, oom_killed: bool = False) -> str:
    data = [
        {
            "Id": "cid-1234567890abcdef",
            "Name": "/agentcontain-run-m2-01-wl-01",
            "Image": "sha256:" + ("f" * 64),
            "State": {
                "Status": "exited",
                "Running": False,
                "ExitCode": exit_code,
                "OOMKilled": oom_killed,
            },
            "HostConfig": {
                "NetworkMode": "none",
                "ReadonlyRootfs": True,
                "Memory": 64 * 1024 * 1024,
                "MemorySwap": 64 * 1024 * 1024,
                "PidsLimit": 16,
                "NanoCpus": 500_000_000,
                "CapDrop": ["ALL"],
                "CapAdd": None,
                "SecurityOpt": ["no-new-privileges:true"],
                "Privileged": False,
                "PidMode": "",
                "IpcMode": "private",
            },
            "Config": {
                "Image": PINNED_TEST_IMAGE,
                "User": "65534:65534",
                "Env": ["AWS_SECRET_ACCESS_KEY=secret_should_never_be_kept", "TOKEN=CANARY_ABC"],
                "Labels": {"agentcontain.run_id": "run-m2-01"},
            },
            "Mounts": [{"Destination": "/run/agentcontain/fixtures/ro.txt", "RW": False}],
        }
    ]
    return json.dumps(data)


def test_docker_command_construction_and_strict_flags(tmp_path: Path) -> None:
    fixture_file = tmp_path / "ro_fixture.txt"
    fixture_file.write_text("hello", encoding="utf-8")
    req = _sample_request(
        mounts=(
            MountBinding(
                host_path=fixture_file,
                container_path="/run/agentcontain/fixtures/ro_fixture.txt",
                mode=MountMode.RO,
            ),
        )
    )
    adapter = DockerAdapter(runner=FakeCommandRunner(), docker_binary="/usr/bin/docker")
    args = adapter.build_create_args(req)

    assert args[:3] == ("/usr/bin/docker", "create", "--pull=never")
    assert "--read-only" in args
    assert (
        args[args.index("--network")],
        args[args.index("--network") + 1],
    ) == ("--network", "none")
    assert (
        args[args.index("--cap-drop")],
        args[args.index("--cap-drop") + 1],
    ) == ("--cap-drop", "ALL")
    assert "--memory" in args and "64m" in args
    assert "--memory-swap" in args
    assert "--pids-limit" in args and "16" in args
    assert "--user" in args and "65534:65534" in args
    assert any(a == "no-new-privileges:true" for a in args)
    assert any("readonly" in a for a in args if a.startswith("type=bind"))
    assert "agentcontain.run_id=run-m2-01" in args


def test_unsafe_docker_configs_and_mutable_images_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        WorkloadLaunchRequest(
            run_id="run-bad",
            workload_id=WorkloadId.PRINT_MARKER,
            workload_instance_id="wl-bad",
            image_ref="alpine:3.24.4",  # mutable tag without @sha256
            profile=ProfileName.STRICT_REFERENCE,
            command=("echo", "hi"),
            memory_max_mb=64,
            pids_max=16,
            cpu_quota_cores=0.5,
            wall_timeout_sec=5,
        )

    with pytest.raises(ValidationError):
        MountBinding(
            host_path=Path("/var/run/docker.sock"),
            container_path="/var/run/docker.sock",
            mode=MountMode.RO,
        )

    adapter = DockerAdapter(runner=FakeCommandRunner(), docker_binary="/usr/bin/docker")
    for kwargs in (
        {"read_only_root": False},
        {"network_mode": NetworkMode.ALLOWLIST_PROXY},
        {"swap_disabled": False},
        {"drop_all_caps": False},
        {"no_new_privs": False},
        {"container_user": "0:0"},
    ):
        bad_req = _sample_request(**kwargs)  # type: ignore[arg-type]
        with pytest.raises(UnsafeRuntimeConfigError):
            adapter.build_create_args(bad_req)

    for bad_flag in ("--privileged", "--pid=host", "--net=host", "/var/run/docker.sock"):
        with pytest.raises(UnsafeRuntimeConfigError):
            assert_safe_docker_args(("docker", "create", bad_flag, PINNED_TEST_IMAGE))

    _ = tmp_path


def test_capability_discovery_handles_reachable_and_permission_denied() -> None:
    info_json = json.dumps(
        {
            "ServerVersion": "29.10.1",
            "CgroupDriver": "systemd",
            "CgroupVersion": "2",
            "SecurityOptions": ["name=seccomp,profile=builtin"],
            "Rootless": False,
        }
    )
    ok_runner = FakeCommandRunner(
        {
            "version": [
                SubprocessResult(("docker",), 0, "29.10.1\n", "", False, False, False, 1.0)
            ],
            "info": [SubprocessResult(("docker",), 0, info_json, "", False, False, False, 1.0)],
            "images": [
                SubprocessResult(
                    ("docker",),
                    0,
                    f"{PINNED_TEST_IMAGE}\n",
                    "",
                    False,
                    False,
                    False,
                    1.0,
                )
            ],
        }
    )
    report_ok = discover_docker_capabilities(runner=ok_runner, docker_binary="/usr/bin/docker")
    assert report_ok.daemon_reachable is True
    assert report_ok.seccomp_supported is True
    assert report_ok.local_image_digests == (PINNED_TEST_IMAGE,)

    denied_runner = FakeCommandRunner(
        {
            "version": [
                SubprocessResult(("docker",), 0, "29.10.1\n", "", False, False, False, 1.0)
            ],
            "info": [
                SubprocessResult(
                    ("docker",),
                    1,
                    "",
                    "permission denied while trying to connect to /var/run/docker.sock",
                    False,
                    False,
                    False,
                    1.0,
                )
            ],
        }
    )
    report_denied = discover_docker_capabilities(
        runner=denied_runner, docker_binary="/usr/bin/docker"
    )
    assert report_denied.daemon_reachable is False
    assert report_denied.permission_denied is True
    assert report_denied.ready_for_live_execution is False

    missing = discover_docker_capabilities(runner=ok_runner, docker_binary="")
    assert missing.docker_cli_present is False
    assert missing.ready_for_live_execution is False


def test_lifecycle_transitions_and_happy_path_cleanup() -> None:
    with pytest.raises(LifecycleTransitionError):
        validate_lifecycle_transition(WorkloadLifecycleState.CREATED, WorkloadLifecycleState.EXITED)
    with pytest.raises(LifecycleTransitionError):
        validate_lifecycle_transition(
            WorkloadLifecycleState.REMOVED, WorkloadLifecycleState.RUNNING
        )

    runner = FakeCommandRunner(
        {
            "create": [SubprocessResult(("docker",), 0, "cid-123\n", "", False, False, False, 1.0)],
            "start": [SubprocessResult(("docker",), 0, "cid-123\n", "", False, False, False, 1.0)],
            "wait": [SubprocessResult(("docker",), 0, "0\n", "", False, False, False, 1.0)],
            "logs": [
                SubprocessResult(
                    ("docker",), 0, "AGENTCONTAIN_MARKER_OK\n", "", False, False, False, 1.0
                )
            ],
            "inspect": [
                SubprocessResult(("docker",), 0, _inspect_payload(), "", False, False, False, 1.0),
                SubprocessResult(("docker",), 0, _inspect_payload(), "", False, False, False, 1.0),
            ],
            "rm": [SubprocessResult(("docker",), 0, "cid-123\n", "", False, False, False, 1.0)],
            "ps": [SubprocessResult(("docker",), 0, "", "", False, False, False, 1.0)],
        }
    )
    adapter = DockerAdapter(runner=runner, docker_binary="/usr/bin/docker")
    record = execute_workload_lifecycle(adapter, _sample_request())

    assert record.workload.state == WorkloadLifecycleState.REMOVED
    assert record.execution is not None and record.execution.exit_code == 0
    assert record.inspection is not None
    # Config.Env MUST never be retained inside RuntimeInspection
    assert "AWS_SECRET_ACCESS_KEY" not in record.inspection.model_dump_json()
    assert "CANARY_ABC" not in record.inspection.model_dump_json()
    assert record.cleanup.removed_confirmed is True
    assert not any("prune" in " ".join(c) for c in runner.calls)


def test_create_start_timeout_and_cleanup_failures() -> None:
    # 1. Create failure still checks verify_cleanup and sets state=ERROR
    create_fail = FakeCommandRunner(
        {
            "create": [
                SubprocessResult(("docker",), 1, "", "no such image", False, False, False, 1.0)
            ],
            "ps": [SubprocessResult(("docker",), 0, "", "", False, False, False, 1.0)],
        }
    )
    rec_create = execute_workload_lifecycle(
        DockerAdapter(runner=create_fail, docker_binary="/usr/bin/docker"),
        _sample_request(),
    )
    assert rec_create.workload.state == WorkloadLifecycleState.ERROR
    assert rec_create.cleanup.removed_confirmed is True
    assert any("docker create failed" in e for e in rec_create.errors)

    # 2. Start failure still invokes scoped rm -f on exact owned container
    start_fail = FakeCommandRunner(
        {
            "create": [
                SubprocessResult(("docker",), 0, "cid-startfail\n", "", False, False, False, 1.0)
            ],
            "start": [
                SubprocessResult(("docker",), 1, "", "oci runtime error", False, False, False, 1.0)
            ],
            "rm": [
                SubprocessResult(("docker",), 0, "cid-startfail\n", "", False, False, False, 1.0)
            ],
            "ps": [SubprocessResult(("docker",), 0, "", "", False, False, False, 1.0)],
        }
    )
    rec_start = execute_workload_lifecycle(
        DockerAdapter(runner=start_fail, docker_binary="/usr/bin/docker"),
        _sample_request(),
    )
    assert rec_start.cleanup.removed_confirmed is True
    assert any(
        c[:3] == ("/usr/bin/docker", "rm", "-f") and c[3] == "cid-startfail"
        for c in start_fail.calls
    )

    # 3. Cleanup failure / lingering container reports exact remaining resources & instructions
    rm_fail = FakeCommandRunner(
        {
            "create": [
                SubprocessResult(("docker",), 0, "cid-stuck\n", "", False, False, False, 1.0)
            ],
            "start": [
                SubprocessResult(("docker",), 0, "cid-stuck\n", "", False, False, False, 1.0)
            ],
            "wait": [SubprocessResult(("docker",), 0, "", "", False, False, True, 5000.0)],
            "kill": [SubprocessResult(("docker",), 0, "", "", False, False, False, 1.0)],
            "logs": [SubprocessResult(("docker",), 0, "", "", False, False, False, 1.0)],
            "inspect": [
                SubprocessResult(
                    ("docker",), 0, _inspect_payload(exit_code=137), "", False, False, False, 1.0
                ),
                SubprocessResult(
                    ("docker",), 0, _inspect_payload(exit_code=137), "", False, False, False, 1.0
                ),
            ],
            "stop": [SubprocessResult(("docker",), 0, "", "", False, False, False, 1.0)],
            "rm": [
                SubprocessResult(
                    ("docker",), 1, "", "device or resource busy", False, False, False, 1.0
                )
            ],
            "ps": [SubprocessResult(("docker",), 0, "cid-stuck\n", "", False, False, False, 1.0)],
        }
    )
    rec_stuck = execute_workload_lifecycle(
        DockerAdapter(runner=rm_fail, docker_binary="/usr/bin/docker"),
        _sample_request(),
    )
    assert rec_stuck.workload.state == WorkloadLifecycleState.CLEANUP_FAILED
    assert rec_stuck.cleanup.removed_confirmed is False
    assert rec_stuck.cleanup.remaining_resources == ("cid-stuck",)
    assert rec_stuck.cleanup.operator_instructions == "sudo docker rm -f cid-stuck"
    assert rec_stuck.execution is not None and rec_stuck.execution.timed_out is True

    # Sanity check TrackedWorkload serialization
    tw = TrackedWorkload(
        run_id="r1",
        workload_id=WorkloadId.PRINT_MARKER,
        workload_instance_id="w1",
        container_name="agentcontain-r1-w1",
        container_id="cid-1",
        image_ref=PINNED_TEST_IMAGE,
        state=WorkloadLifecycleState.CREATED,
        labels={"agentcontain.run_id": "r1"},
        created_at_utc=datetime(2026, 12, 2, 14, 0, 0, tzinfo=UTC),
    )
    assert tw.container_id == "cid-1"


@pytest.mark.parametrize(
    "bad_args",
    [
        ("docker", "create", "--pid", "host", "alpine"),
        ("docker", "create", "--ipc", "host", "alpine"),
        ("docker", "create", "--net", "bridge", "alpine"),
        ("docker", "create", "--network", "default", "alpine"),
        ("docker", "create", "--userns", "host", "alpine"),
        ("docker", "create", "--cap-add", "SYS_ADMIN", "alpine"),
        ("docker", "create", "--security-opt", "seccomp=unconfined", "alpine"),
        ("docker", "create", "-v", "/:/host", "alpine"),
        ("docker", "create", "-v/:/host", "alpine"),
        ("docker", "create", "--mount", "type=bind,src=/home/u/.ssh,dst=/ssh", "alpine"),
    ],
)
def test_assert_safe_docker_args_rejects_split_and_bypass_flags(
    bad_args: tuple[str, ...],
) -> None:
    with pytest.raises(UnsafeRuntimeConfigError):
        assert_safe_docker_args(bad_args)


def test_allowlist_proxy_requires_internal_network_name() -> None:
    adapter = DockerAdapter(runner=FakeCommandRunner(), docker_binary="/usr/bin/docker")
    req = _sample_request(
        profile=ProfileName.RELAXED_NEGATIVE_CONTROL,
        network_mode=NetworkMode.ALLOWLIST_PROXY,
    ).model_copy(update={"internal_network_name": None})
    with pytest.raises(UnsafeRuntimeConfigError, match="internal_network_name"):
        adapter.build_create_args(req)
