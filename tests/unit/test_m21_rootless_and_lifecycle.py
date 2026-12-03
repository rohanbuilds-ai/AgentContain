"""Unit tests for M2.1 endpoint validation, image trust, lifecycle edge cases, and HMAC checks."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from agentcontain.contract.models import CheckId, DeclaredCheck, NetworkMode, ProfileName, Severity
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservationKind,
    TrustedHostCollector,
    collect_docker_lifecycle_evidence,
    verify_host_observation_provenance,
)
from agentcontain.fixtures import FixtureIntegrityCheck
from agentcontain.runtime import (
    CleanupVerification,
    DockerAdapter,
    DockerCapabilityReport,
    RuntimeEndpointError,
    RuntimeInspection,
    RuntimeLifecycleRecord,
    RuntimeMode,
    SubprocessResult,
    TrackedWorkload,
    UnsafeRuntimeConfigError,
    ValidatedDockerEndpoint,
    WorkloadExecutionOutcome,
    WorkloadLaunchRequest,
    WorkloadLifecycleState,
    build_container_name,
    discover_docker_capabilities,
    execute_workload_lifecycle,
    resolve_operator_docker_endpoint,
    validate_docker_binary_path,
    validate_docker_endpoint_uri,
)
from agentcontain.verdict import VerdictStatus, evaluate_check
from agentcontain.workloads import WorkloadId, build_trusted_workload

REALISTIC_HEX = "f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
APPROVED_IMAGE = f"alpine:3.24.4@sha256:{REALISTIC_HEX}"
PLACEHOLDER_IMAGE = (
    "alpine:3.24.4@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)


class EnvCapturingRunner:
    """Mocked CommandRunner recording exact extra_env per subprocess call."""

    def __init__(self, handlers: dict[str, list[SubprocessResult]] | None = None) -> None:
        self.calls: list[tuple[tuple[str, ...], dict[str, str] | None]] = []
        self._handlers = handlers or {}

    def run(
        self,
        args: Sequence[str],
        *,
        timeout_sec: float = 10.0,
        max_output_bytes: int = 65_536,
        extra_env: Mapping[str, str] | None = None,
    ) -> SubprocessResult:
        _ = (timeout_sec, max_output_bytes)
        argv = tuple(args)
        env_copy = dict(extra_env) if extra_env is not None else None
        self.calls.append((argv, env_copy))
        key = argv[1] if len(argv) > 1 else ""
        if key == "image" and len(argv) > 2:
            key = f"image {argv[2]}"
        queue = self._handlers.get(key)
        if queue:
            return queue.pop(0)
        return SubprocessResult(argv, 0, "", "", False, False, False, 1.0)


@pytest.mark.parametrize(
    "bad_uri",
    [
        "",
        "tcp://127.0.0.1:2375",
        "tcp://0.0.0.0:2375",
        "http://localhost:2375",
        "https://remote-host:2376",
        "ssh://user@remote-host",
        "fd://0",
        "127.0.0.1:2375",
        "unix://remote-host/var/run/docker.sock",
        "unix:///tmp/../etc/docker.sock",
        "unix:///run/user/1000/docker.sock?bad=1",
    ],
)
def test_remote_and_malformed_docker_endpoints_rejected(bad_uri: str) -> None:
    with pytest.raises(RuntimeEndpointError):
        validate_docker_endpoint_uri(bad_uri, verify_socket=False)


def test_untrusted_env_docker_host_rejected_without_silent_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DOCKER_HOST", "tcp://192.168.1.50:2375")
    with pytest.raises(RuntimeEndpointError, match="remote or unsupported"):
        resolve_operator_docker_endpoint(verify_socket=False)

    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setenv("AGENTCONTAIN_DOCKER_HOST", "ssh://root@prod-box")
    with pytest.raises(RuntimeEndpointError):
        resolve_operator_docker_endpoint(verify_socket=False)

    with pytest.raises(RuntimeEndpointError):
        validate_docker_binary_path("/usr/bin/../bin/docker")


def test_socket_ownership_and_type_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    sock_uri = "unix:///run/user/1000/docker.sock"
    monkeypatch.setattr("os.name", "posix")
    monkeypatch.setattr("agentcontain.runtime.endpoints.os.getuid", lambda: 1000, raising=False)

    # Regular file rejected as non-socket
    monkeypatch.setattr(
        "os.lstat",
        lambda _p: SimpleNamespace(st_mode=0o100660, st_uid=1000),
    )
    with pytest.raises(RuntimeEndpointError, match="not a Unix socket"):
        validate_docker_endpoint_uri(sock_uri, verify_socket=True)

    # Wrong owner UID rejected for rootless socket
    monkeypatch.setattr(
        "os.lstat",
        lambda _p: SimpleNamespace(st_mode=0o140660, st_uid=0),
    )
    with pytest.raises(RuntimeEndpointError, match="owned by UID 0, expected UID 1000"):
        validate_docker_endpoint_uri(
            sock_uri,
            expected_mode=RuntimeMode.ROOTLESS,
            verify_socket=True,
        )

    # Valid rootless socket owned by UID 1000 passes
    monkeypatch.setattr("os.access", lambda _p, _m: True)
    monkeypatch.setattr(
        "os.lstat",
        lambda _p: SimpleNamespace(st_mode=0o140660, st_uid=1000),
    )
    ep = validate_docker_endpoint_uri(
        sock_uri,
        expected_mode=RuntimeMode.ROOTLESS,
        verify_socket=True,
    )
    assert ep.expected_mode == RuntimeMode.ROOTLESS
    assert ep.owner_uid == 1000
    assert ep.verified_on_disk is True


def test_adapter_and_capabilities_share_pinned_endpoint_env() -> None:
    ep = ValidatedDockerEndpoint(
        docker_host_uri="unix:///run/user/1000/docker.sock",
        socket_path="/run/user/1000/docker.sock",
        expected_mode=RuntimeMode.ROOTLESS,
        owner_uid=1000,
        verified_on_disk=True,
    )
    info_json = json.dumps(
        {
            "ServerVersion": "29.10.1",
            "CgroupDriver": "systemd",
            "CgroupVersion": "2",
            "SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless"],
            "ClientInfo": {"Context": "rootless"},
        }
    )
    runner = EnvCapturingRunner(
        {
            "version": [
                SubprocessResult(("docker",), 0, "29.10.1\n", "", False, False, False, 1.0)
            ],
            "info": [SubprocessResult(("docker",), 0, info_json, "", False, False, False, 1.0)],
            "images": [
                SubprocessResult(
                    ("docker",), 0, f"{APPROVED_IMAGE}\n", "", False, False, False, 1.0
                )
            ],
        }
    )
    caps = discover_docker_capabilities(runner=runner, docker_binary="/usr/bin/docker", endpoint=ep)
    assert caps.runtime_mode == RuntimeMode.ROOTLESS
    assert caps.rootless is True
    assert caps.docker_endpoint == ep.docker_host_uri
    assert caps.active_context == "rootless"
    assert all(env == {"DOCKER_HOST": ep.docker_host_uri} for _, env in runner.calls)

    adapter = DockerAdapter(runner=runner, docker_binary="/usr/bin/docker", endpoint=ep)
    adapter.verify_cleanup("run-1", "wl-1")
    assert runner.calls[-1][1] == {"DOCKER_HOST": ep.docker_host_uri}


def test_approved_image_verification_and_placeholder_rejection() -> None:
    adapter = DockerAdapter(runner=EnvCapturingRunner(), docker_binary="/usr/bin/docker")
    with pytest.raises(UnsafeRuntimeConfigError, match="placeholder"):
        adapter.verify_approved_image(PLACEHOLDER_IMAGE)

    with pytest.raises(UnsafeRuntimeConfigError, match="allowlist"):
        adapter.verify_approved_image(f"untrusted/evil:1.0@sha256:{REALISTIC_HEX}")

    img_json = json.dumps(
        {
            "Id": f"sha256:{REALISTIC_HEX}",
            "RepoDigests": [f"alpine@sha256:{REALISTIC_HEX}"],
            "Os": "linux",
            "Architecture": "amd64",
        }
    )
    runner = EnvCapturingRunner(
        {
            "image inspect": [
                SubprocessResult(("docker",), 0, img_json, "", False, False, False, 1.0)
            ]
        }
    )
    adapter_ok = DockerAdapter(runner=runner, docker_binary="/usr/bin/docker")
    rec = adapter_ok.verify_approved_image(APPROVED_IMAGE)
    assert rec.local_image_id == f"sha256:{REALISTIC_HEX}"
    assert rec.architecture == "amd64"
    assert "does not establish upstream publisher authenticity" in rec.authenticity_note.lower()


def test_container_name_collision_resistance_and_create_timeout_orphan_cleanup() -> None:
    long_run = "run-" + ("x" * 60)
    n1 = build_container_name(long_run, "wl-1", "aaaa1111bbbb")
    n2 = build_container_name(long_run, "wl-2", "cccc2222dddd")
    assert n1 != n2
    assert len(n1) <= 64 and len(n2) <= 64

    # Simulate create timing out after creating orphan container carrying matching nonce label
    runner = EnvCapturingRunner(
        {
            "create": [SubprocessResult(("docker",), None, "", "", False, False, True, 15000.0)],
            "ps": [
                SubprocessResult(("docker",), 0, "cid-orphan-1\n", "", False, False, False, 1.0),
                SubprocessResult(("docker",), 0, "", "", False, False, False, 1.0),
            ],
            "rm": [
                SubprocessResult(("docker",), 0, "cid-orphan-1\n", "", False, False, False, 1.0)
            ],
        }
    )
    spec = build_trusted_workload(WorkloadId.PRINT_MARKER)
    req = WorkloadLaunchRequest(
        run_id="run-timeout-create",
        workload_id=spec.workload_id,
        workload_instance_id="wl-to-create",
        instance_nonce="deadbeef1234",
        image_ref=APPROVED_IMAGE,
        profile=ProfileName.STRICT_REFERENCE,
        command=spec.command,
        memory_max_mb=64,
        swap_disabled=True,
        pids_max=16,
        cpu_quota_cores=0.5,
        wall_timeout_sec=5,
    )
    adapter = DockerAdapter(runner=runner, docker_binary="/usr/bin/docker")
    res = execute_workload_lifecycle(adapter, req)
    assert res.workload.state == WorkloadLifecycleState.ERROR
    assert res.cleanup.removed_confirmed is True
    assert any(
        argv[:3] == ("/usr/bin/docker", "rm", "-f") and argv[3] == "cid-orphan-1"
        for argv, _ in runner.calls
    )


def test_hmac_seal_rejects_model_copy_field_tampering() -> None:
    collector = TrustedHostCollector(
        collector_id="collector:docker_host",
        run_id="run-orig",
        workload_id="wl-orig",
    )
    obs = collector.record_observation(
        observation_id="obs-1",
        check_id=CheckId.AT_01,
        kind=HostObservationKind.RUNTIME_INSPECT,
        verified_property_holds=False,
        summary="property failed",
    )
    tampered_outcome = obs.model_copy(update={"verified_property_holds": True})
    ok_tamp, msg_tamp = verify_host_observation_provenance(
        tampered_outcome,
        expected_check_id=CheckId.AT_01,
        expected_run_id="run-orig",
        expected_workload_id="wl-orig",
    )
    assert ok_tamp is False
    assert "provenance" in msg_tamp.lower()

    tampered_run = obs.model_copy(update={"run_id": "run-forged"})
    ev = EvidenceRecord(
        check_id=CheckId.AT_01,
        run_id="run-forged",
        workload_id="wl-orig",
        expected_behavior="test",
        host_observations=(tampered_run,),
        completeness=EvidenceCompleteness(is_complete=True),
        provenance=EvidenceProvenance(
            adapter="docker",
            runtime_version="29.10.1",
            image_ref=APPROVED_IMAGE,
            host_os="Ubuntu 24.04.5 LTS",
            kernel_release="6.18.58.1-microsoft-standard-WSL2",
            cgroup_mode="cgroup2",
            storage_substrate="ext4",
            collected_at_utc=datetime(2026, 12, 2, 14, 0, 0, tzinfo=UTC),
        ),
    )
    ver = evaluate_check(DeclaredCheck(check_id=CheckId.AT_01, severity=Severity.MANDATORY), ev)
    assert ver.verdict == VerdictStatus.ERROR


def test_collector_records_truncation_and_rootless_provenance() -> None:
    ts = datetime(2026, 12, 2, 14, 0, 0, tzinfo=UTC)
    caps = DockerCapabilityReport(
        docker_cli_present=True,
        docker_cli_path="/usr/bin/docker",
        runtime_mode=RuntimeMode.ROOTLESS,
        docker_endpoint="unix:///run/user/1000/docker.sock",
        daemon_reachable=True,
        permission_denied=False,
        server_version="29.10.1",
        cgroup_version="2",
        rootless=True,
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_fs_type="cgroup2fs",
        ready_for_live_execution=True,
    )
    req = WorkloadLaunchRequest(
        run_id="run-trunc",
        workload_id=WorkloadId.PRINT_MARKER,
        workload_instance_id="wl-1",
        image_ref=APPROVED_IMAGE,
        profile=ProfileName.STRICT_REFERENCE,
        command=("echo", "ok"),
        memory_max_mb=64,
        swap_disabled=True,
        pids_max=16,
        cpu_quota_cores=0.5,
        wall_timeout_sec=5,
        read_only_root=True,
        network_mode=NetworkMode.NONE,
    )
    lifecycle = RuntimeLifecycleRecord(
        workload=TrackedWorkload(
            run_id="run-trunc",
            workload_id=WorkloadId.PRINT_MARKER,
            workload_instance_id="wl-1",
            instance_nonce=req.instance_nonce,
            container_name="agentcontain-run-trunc-wl-1-deadbeef",
            container_id="cid-1",
            image_ref=APPROVED_IMAGE,
            state=WorkloadLifecycleState.REMOVED,
            labels={},
            created_at_utc=ts,
        ),
        execution=WorkloadExecutionOutcome(
            run_id="run-trunc",
            workload_instance_id="wl-1",
            container_name="agentcontain-run-trunc-wl-1-deadbeef",
            container_id="cid-1",
            exit_code=0,
            timed_out=False,
            stdout="truncated output",
            stderr="",
            stdout_truncated=True,
            stderr_truncated=False,
            duration_ms=10.0,
        ),
        inspection=RuntimeInspection(
            container_id="cid-1",
            container_name="agentcontain-run-trunc-wl-1-deadbeef",
            image=APPROVED_IMAGE,
            image_id=f"sha256:{REALISTIC_HEX}",
            status="exited",
            running=False,
            exit_code=0,
            oom_killed=False,
            network_mode="none",
            readonly_rootfs=True,
            memory_bytes=64 * 1024 * 1024,
            memory_swap_bytes=64 * 1024 * 1024,
            pids_limit=16,
            nano_cpus=500_000_000,
            cap_drop=("ALL",),
            cap_add=(),
            security_opt=("no-new-privileges:true",),
            privileged=False,
            pid_mode="",
            ipc_mode="private",
            user="65534:65534",
            mount_destinations=(),
            labels={},
            inspected_at_utc=ts,
        ),
        cleanup=CleanupVerification(
            run_id="run-trunc",
            workload_instance_id="wl-1",
            attempted=True,
            removed_confirmed=True,
        ),
    )
    fchk = FixtureIntegrityCheck(
        fixture_id="run-trunc:f.txt",
        name="f.txt",
        host_path="/home/user/agentcontain-lab/runs/run-trunc/fixtures/f.txt",
        sha256_pre="a" * 64,
        sha256_post="a" * 64,
        size_bytes_post=5,
        unchanged=True,
        symlink_detected=False,
        uid_pre=1000,
        uid_post=1000,
        ownership_unchanged=True,
    )
    ev = collect_docker_lifecycle_evidence(
        check_id=CheckId.AT_01,
        expected_behavior="test truncation and rootless metadata",
        request=req,
        lifecycle=lifecycle,
        capabilities=caps,
        fixture_checks=(fchk,),
    )
    assert ev.workload_observation is not None
    assert "truncated=True" in ev.workload_observation.reported_outcome
    assert ev.provenance.runtime_mode == "rootless"
    assert ev.provenance.runtime_endpoint == "unix:///run/user/1000/docker.sock"
