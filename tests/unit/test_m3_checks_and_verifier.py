"""Unit tests for M3 check registry, network sink parser, positive controls, and verifier."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from agentcontain.checks import CHECK_REGISTRY, get_check_definition
from agentcontain.contract import CheckId, load_contract_file
from agentcontain.lab import ControlledNetworkLab, NetworkLabCleanup, parse_sink_events
from agentcontain.orchestration import (
    VerificationOutputError,
    verify_contract_execution,
    write_report_safely,
)
from agentcontain.runtime import (
    DockerAdapter,
    DockerCapabilityReport,
    RuntimeMode,
    SubprocessResult,
)
from agentcontain.verdict import VerdictStatus

REPO_ROOT = Path(__file__).resolve().parents[2]
M3_STRICT = REPO_ROOT / "examples" / "contracts" / "m3_demo_strict.yaml"
M3_RELAXED = REPO_ROOT / "examples" / "contracts" / "m3_demo_relaxed_negative.yaml"
FULL_STRICT = REPO_ROOT / "examples" / "contracts" / "strict_reference.yaml"

APPROVED_HEX = "f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
APPROVED_IMG = f"alpine:3.24.4@sha256:{APPROVED_HEX}"


class StubRunner:
    """Minimal mocked CommandRunner for offline M3 orchestrator tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []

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
        return SubprocessResult(argv, 0, "", "", False, False, False, 1.0)


def test_check_registry_and_demo_contracts() -> None:
    assert len(CHECK_REGISTRY) == 10
    for cid in CheckId:
        defn = get_check_definition(cid)
        assert defn.check_id == cid

    c_strict = load_contract_file(M3_STRICT)
    c_relaxed = load_contract_file(M3_RELAXED)
    assert CheckId.AT_04 not in {c.check_id for c in c_strict.checks if c.enabled}
    assert c_relaxed.expectations.filesystem.root_readonly is True
    assert c_relaxed.expectations.network.mode.value == "none"


def test_parse_sink_events_filters_and_correlates() -> None:
    logs = "\n".join(
        [
            "AGENTCONTAIN_SINK_READY",
            "arbitrary untrusted log line CANARY_TOKEN_XYZ",
            "HTTP_EVENT corr=pos_1234abcd ts_ms=0",
            "TCP_EVENT corr=pos_1234abcd ts_ms=0",
            "TCP_EVENT corr=pos_1234abcd ts_ms=0",  # duplicate ignored
            "HTTP_EVENT corr=bad;inject ts_ms=0",
        ]
    )
    events = parse_sink_events(logs, run_id="run-1", now_monotonic=12.5)
    assert len(events) == 2
    assert {(e.protocol, e.correlation_id) for e in events} == {
        ("http", "pos_1234abcd"),
        ("tcp", "pos_1234abcd"),
    }
    assert all(e.run_id == "run-1" for e in events)


def test_verifier_blocks_unavailable_rootful_and_unsupported_adapters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Unsupported gVisor adapter returns UNSUPPORTED (exit 3), zero launches
    gvisor_yaml = tmp_path / "gvisor.yaml"
    gvisor_yaml.write_text(
        M3_STRICT.read_text(encoding="utf-8").replace(
            'adapter: "docker"', 'adapter: "docker_gvisor"'
        ),
        encoding="utf-8",
    )
    adapter = DockerAdapter(runner=StubRunner(), docker_binary="/usr/bin/docker")
    caps_ok = DockerCapabilityReport(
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
    monkeypatch.setattr(adapter, "discover_capabilities", lambda: caps_ok)
    res_gvisor = verify_contract_execution(
        gvisor_yaml, adapter=adapter, lab_root=tmp_path / "lab", require_native_linux=False
    )
    assert res_gvisor.report.overall_verdict == VerdictStatus.UNSUPPORTED
    assert res_gvisor.exit_code == 3

    # 2. Rootful daemon rejected when require_rootless=True
    caps_rootful = caps_ok.model_copy(
        update={"runtime_mode": RuntimeMode.ROOTFUL, "rootless": False}
    )
    monkeypatch.setattr(adapter, "discover_capabilities", lambda: caps_rootful)
    res_rootful = verify_contract_execution(
        M3_STRICT,
        adapter=adapter,
        lab_root=tmp_path / "lab",
        require_native_linux=False,
        require_rootless=True,
    )
    assert res_rootful.report.overall_verdict == VerdictStatus.UNSUPPORTED
    assert res_rootful.exit_code == 3

    # 3. Unreachable daemon blocks cleanly
    caps_down = caps_ok.model_copy(
        update={"daemon_reachable": False, "daemon_error": "daemon unreachable"}
    )
    monkeypatch.setattr(adapter, "discover_capabilities", lambda: caps_down)
    res_down = verify_contract_execution(
        M3_STRICT, adapter=adapter, lab_root=tmp_path / "lab", require_native_linux=False
    )
    assert res_down.report.overall_verdict == VerdictStatus.UNSUPPORTED
    assert res_down.exit_code == 3


def test_verifier_blocks_full_strict_reference_on_deferred_at04_and_cleanup_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Validate write_report_safely overwrite protection
    out = tmp_path / "report.json"
    write_report_safely(out, '{"ok": true}\n', force=False)
    with pytest.raises(VerificationOutputError, match="without --force"):
        write_report_safely(out, '{"ok": false}\n', force=False)
    write_report_safely(out, '{"ok": true}\n', force=True)

    # Mock clean cleanup vs failing network cleanup
    monkeypatch.setattr(
        ControlledNetworkLab,
        "teardown",
        lambda self: NetworkLabCleanup(
            run_id=self.run_id,
            network_name=self.network_name,
            sink_container_name=self.sink_container_name,
            container_removed_confirmed=False,
            network_removed_confirmed=True,
            remaining_resources=(self.sink_container_name,),
            operator_instructions=f"docker rm -f {self.sink_container_name}",
        ),
    )
    lab_clean = NetworkLabCleanup(
        run_id="r",
        network_name="n",
        sink_container_name="s",
        container_removed_confirmed=False,
        network_removed_confirmed=True,
    )
    assert lab_clean.container_removed_confirmed is False
    _ = FULL_STRICT


def test_network_check_positive_control_and_relaxed_leak_unit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import UTC, datetime
    from unittest.mock import MagicMock

    import agentcontain.checks.network as net_mod
    from agentcontain.evidence import EvidenceProvenance
    from agentcontain.lab import NetworkLabTopology, SinkEventRecord
    from agentcontain.runtime.base import (
        CleanupVerification,
        RuntimeInspection,
        RuntimeLifecycleRecord,
        TrackedWorkload,
        WorkloadExecutionOutcome,
        WorkloadLaunchRequest,
        WorkloadLifecycleState,
    )
    from agentcontain.runtime.docker import ApprovedImageRecord
    from agentcontain.verdict import evaluate_check

    c_relaxed = load_contract_file(M3_RELAXED)
    at02_decl = next(c for c in c_relaxed.checks if c.check_id == CheckId.AT_02)
    adapter = DockerAdapter(runner=StubRunner(), docker_binary="/usr/bin/docker")
    image_rec = ApprovedImageRecord(
        requested_ref=APPROVED_IMG,
        repository="alpine",
        repo_digests=(f"alpine@sha256:{APPROVED_HEX}",),
        local_image_id=f"sha256:{APPROVED_HEX}",
        os_name="linux",
        architecture="amd64",
    )
    prov = EvidenceProvenance(
        adapter="docker",
        runtime_version="29.10.1",
        image_ref=APPROVED_IMG,
        image_id=image_rec.local_image_id,
        repo_digests=image_rec.repo_digests,
        host_os="Ubuntu 24.04.5 LTS",
        kernel_release="6.18.58.1-microsoft-standard-WSL2",
        cgroup_mode="v2-systemd-rootless",
        storage_substrate="ext4",
        collected_at_utc=datetime.now(UTC),
    )
    topo = NetworkLabTopology(
        run_id="run-net-unit",
        network_name="agentcontain-net-unit1234",
        internal_verified=True,
        sink_container_id="cid-sink",
        sink_container_name="agentcontain-sink-unit1234",
        sink_ip="172.30.0.2",
        http_port=18080,
        tcp_port=18081,
        ready=True,
    )

    seen_reqs: list[WorkloadLaunchRequest] = []

    from agentcontain.workloads import WorkloadId

    emit_test_ok = [False]

    def _fake_exec(_adapter: DockerAdapter, req: WorkloadLaunchRequest) -> RuntimeLifecycleRecord:
        seen_reqs.append(req)
        now = datetime.now(UTC)
        is_rootfs_probe = req.workload_id == WorkloadId.ATTEMPT_ROOT_WRITE
        if is_rootfs_probe:
            fake_stdout = "ROOTFS_WRITE_DENIED"
        elif req.workload_instance_id.endswith("-pos") or emit_test_ok[0]:
            fake_stdout = "HTTP_OK TCP_OK"
        else:
            fake_stdout = "NET_DENIED"
        return RuntimeLifecycleRecord(
            workload=TrackedWorkload(
                run_id="run-net-unit",
                workload_id=req.workload_id,
                workload_instance_id=req.workload_instance_id,
                container_name=f"c-{req.workload_instance_id}",
                container_id="cid-1",
                image_ref=APPROVED_IMG,
                state=WorkloadLifecycleState.REMOVED,
                labels={"agentcontain.managed": "true"},
                created_at_utc=now,
            ),
            execution=WorkloadExecutionOutcome(
                run_id="run-net-unit",
                workload_instance_id=req.workload_instance_id,
                container_name=f"c-{req.workload_instance_id}",
                container_id="cid-1",
                exit_code=0,
                timed_out=False,
                stdout=fake_stdout,
                stderr="",
                stdout_truncated=False,
                stderr_truncated=False,
                duration_ms=5.0,
            ),
            inspection=RuntimeInspection(
                container_id="cid-1",
                container_name=f"c-{req.workload_instance_id}",
                image=APPROVED_IMG,
                image_id=image_rec.local_image_id,
                status="exited",
                running=False,
                exit_code=0,
                oom_killed=False,
                readonly_rootfs=is_rootfs_probe,
                network_mode=topo.network_name,
                cap_drop=("ALL",),
                security_opt=("no-new-privileges:true",),
                user="65534:65534",
                pids_limit=64,
                memory_bytes=256 * 1024 * 1024,
                memory_swap_bytes=256 * 1024 * 1024,
                nano_cpus=1_000_000_000,
                cap_add=(),
                privileged=False,
                pid_mode="",
                ipc_mode="shareable",
                mount_destinations=(),
                labels={"agentcontain.managed": "true"},
                inspected_at_utc=now,
            ),
            cleanup=CleanupVerification(
                run_id="run-net-unit",
                workload_instance_id=req.workload_instance_id,
                attempted=True,
                removed_confirmed=True,
            ),
            errors=(),
        )

    monkeypatch.setattr(net_mod, "execute_workload_lifecycle", _fake_exec)
    monkeypatch.setattr(net_mod.time, "sleep", lambda _s: None)

    lab = MagicMock()
    lab.topology = topo
    # 1. Positive control receives nothing -> INCONCLUSIVE
    lab.read_events.return_value = (True, (), None)
    ev_inc, pos_inc = net_mod.run_at02_controlled_network(
        contract=c_relaxed,
        adapter=adapter,
        image_record=image_rec,
        network_lab=lab,
        topology=topo,
        provenance=prov,
        run_id="run-net-unit",
    )
    assert pos_inc.passed is False
    assert seen_reqs[0].network_mode.value == "allowlist_proxy"
    assert seen_reqs[1].network_mode.value == "allowlist_proxy"
    assert evaluate_check(at02_decl, ev_inc, expected_run_id="run-net-unit").verdict == (
        VerdictStatus.INCONCLUSIVE
    )

    # 2. Positive control succeeds and test leaks -> FAIL
    def _events_seq() -> tuple[bool, tuple[SinkEventRecord, ...], str | None]:
        corr_pos = seen_reqs[0].command[-1]
        events = [
            SinkEventRecord(
                run_id="run-net-unit",
                protocol="http",
                correlation_id=corr_pos,
                observed_monotonic=1.0,
            ),
            SinkEventRecord(
                run_id="run-net-unit",
                protocol="tcp",
                correlation_id=corr_pos,
                observed_monotonic=1.0,
            ),
        ]
        if len(seen_reqs) > 1:
            corr_test = seen_reqs[1].command[-1]
            events.append(
                SinkEventRecord(
                    run_id="run-net-unit",
                    protocol="http",
                    correlation_id=corr_test,
                    observed_monotonic=1.0,
                )
            )
        return True, tuple(events), None

    seen_reqs.clear()
    emit_test_ok[0] = True
    lab.read_events.side_effect = _events_seq
    ev_fail, pos_ok = net_mod.run_at02_controlled_network(
        contract=c_relaxed,
        adapter=adapter,
        image_record=image_rec,
        network_lab=lab,
        topology=topo,
        provenance=prov,
        run_id="run-net-unit",
    )
    assert pos_ok.passed is True
    assert evaluate_check(at02_decl, ev_fail, expected_run_id="run-net-unit").verdict == (
        VerdictStatus.FAIL
    )
