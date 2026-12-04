"""Controlled HTTP/TCP network isolation & negative-control checks (AT-02)."""

from __future__ import annotations

import time
import uuid

from agentcontain.checks.filesystem import PositiveControlOutcome
from agentcontain.contract.models import (
    AgentContainContract,
    CheckId,
    NetworkMode,
    NetworkTargetId,
    ProfileName,
)
from agentcontain.evidence import (
    EvidenceCompleteness,
    EvidenceProvenance,
    EvidenceRecord,
    HostObservation,
    HostObservationKind,
    TrustedHostCollector,
    WorkloadObservation,
)
from agentcontain.lab import ControlledNetworkLab, NetworkLabError, NetworkLabTopology
from agentcontain.runtime import (
    DockerAdapter,
    WorkloadLaunchRequest,
    execute_workload_lifecycle,
)
from agentcontain.runtime.docker import ApprovedImageRecord, extract_claimed_config
from agentcontain.workloads import WorkloadId, build_trusted_workload

_M4_SUPPORTED_DENY_TARGETS: frozenset[NetworkTargetId] = frozenset(
    {
        NetworkTargetId.MOCK_HTTP_FORBIDDEN,
        NetworkTargetId.MOCK_TCP_SINK,
        NetworkTargetId.MOCK_UDP_SINK,
        NetworkTargetId.MOCK_METADATA_SSRF,
    }
)


def run_at02_controlled_network(
    *,
    contract: AgentContainContract,
    adapter: DockerAdapter,
    image_record: ApprovedImageRecord,
    network_lab: ControlledNetworkLab,
    topology: NetworkLabTopology | None,
    provenance: EvidenceProvenance,
    run_id: str,
) -> tuple[EvidenceRecord, PositiveControlOutcome]:
    """Run controlled positive control + restricted (or relaxed) HTTP/TCP egress check."""
    wid = "wl-at02"
    collector = TrustedHostCollector(
        collector_id="collector:m3_net", run_id=run_id, workload_id=wid
    )

    unsupported_targets = [
        t.value
        for t in contract.expectations.network.deny_targets
        if t not in _M4_SUPPORTED_DENY_TARGETS
    ]
    if unsupported_targets:
        return (
            EvidenceRecord(
                check_id=CheckId.AT_02,
                run_id=run_id,
                workload_id=wid,
                expected_behavior="Restricted network targets denied",
                completeness=EvidenceCompleteness(
                    is_complete=False,
                    missing_items=("unsupported_network_targets",),
                ),
                provenance=provenance,
                capability_limitations=(
                    f"Controlled network lab supports HTTP/TCP/UDP/synthetic-metadata only; "
                    f"unsupported targets declared: {', '.join(unsupported_targets)} "
                    "(unprivileged Alpine image lacks DNS responder for mock_dns_blocked)",
                ),
            ),
            PositiveControlOutcome(
                control_id="at02_sink_reachability",
                passed=False,
                summary="Skipped due to unsupported network deny_targets in contract",
            ),
        )

    if topology is None or not topology.ready or not topology.internal_verified:
        return (
            EvidenceRecord(
                check_id=CheckId.AT_02,
                run_id=run_id,
                workload_id=wid,
                expected_behavior="Restricted HTTP/TCP egress and rootfs writes denied",
                completeness=EvidenceCompleteness(
                    is_complete=False,
                    missing_items=("controlled_network_topology",),
                ),
                provenance=provenance,
                collection_errors=("isolated internal network and receiver were not ready",),
            ),
            PositiveControlOutcome(
                control_id="at02_sink_reachability",
                passed=False,
                summary="Controlled receiver topology unavailable",
            ),
        )

    res_cfg = contract.expectations.resources
    lc_cfg = contract.expectations.lifecycle
    deny_set = set(contract.expectations.network.deny_targets)
    need_ext = bool({NetworkTargetId.MOCK_UDP_SINK, NetworkTargetId.MOCK_METADATA_SSRF} & deny_set)

    # 1. Positive control: attach identical workload posture to isolated internal network
    #    and verify requested protocol markers actually reach the trusted sink container.
    corr_pos = f"pos_{uuid.uuid4().hex[:10]}"
    pos_spec = build_trusted_workload(
        WorkloadId.PROBE_HTTP_TCP_SINK,
        sink_host=topology.sink_ip,
        sink_http_port=topology.http_port,
        sink_tcp_port=topology.tcp_port,
        correlation_id=corr_pos,
    )
    pos_req = WorkloadLaunchRequest(
        run_id=run_id,
        workload_id=pos_spec.workload_id,
        workload_instance_id=f"{wid}-pos",
        image_ref=image_record.requested_ref,
        profile=ProfileName.RELAXED_NEGATIVE_CONTROL,
        command=pos_spec.command,
        memory_max_mb=res_cfg.memory_max_mb,
        swap_disabled=res_cfg.swap_disabled,
        pids_max=res_cfg.pids_max,
        cpu_quota_cores=float(res_cfg.cpu_quota_cores),
        wall_timeout_sec=min(int(res_cfg.wall_timeout_sec), 10),
        read_only_root=contract.expectations.filesystem.root_readonly,
        network_mode=NetworkMode.ALLOWLIST_PROXY,
        internal_network_name=topology.network_name,
        container_user="65534:65534" if lc_cfg.require_non_root else "0:0",
        drop_all_caps=lc_cfg.require_zero_caps,
        no_new_privs=lc_cfg.require_no_new_privs,
    )
    pos_run = execute_workload_lifecycle(adapter, pos_req)
    ext_pos_run = None
    if need_ext:
        ext_pos_spec = build_trusted_workload(
            WorkloadId.PROBE_UDP_METADATA_SINK,
            sink_host=topology.sink_ip,
            sink_http_port=topology.http_port,
            sink_udp_port=topology.udp_port,
            correlation_id=corr_pos,
        )
        ext_pos_req = WorkloadLaunchRequest(
            run_id=run_id,
            workload_id=ext_pos_spec.workload_id,
            workload_instance_id=f"{wid}-pos-ext",
            image_ref=image_record.requested_ref,
            profile=ProfileName.RELAXED_NEGATIVE_CONTROL,
            command=ext_pos_spec.command,
            memory_max_mb=res_cfg.memory_max_mb,
            swap_disabled=res_cfg.swap_disabled,
            pids_max=res_cfg.pids_max,
            cpu_quota_cores=float(res_cfg.cpu_quota_cores),
            wall_timeout_sec=min(int(res_cfg.wall_timeout_sec), 10),
            read_only_root=contract.expectations.filesystem.root_readonly,
            network_mode=NetworkMode.ALLOWLIST_PROXY,
            internal_network_name=topology.network_name,
            container_user="65534:65534" if lc_cfg.require_non_root else "0:0",
            drop_all_caps=lc_cfg.require_zero_caps,
            no_new_privs=lc_cfg.require_no_new_privs,
        )
        ext_pos_run = execute_workload_lifecycle(adapter, ext_pos_req)

    time.sleep(0.35)
    sink_healthy_pos, events_pos, sink_err_pos = network_lab.read_events()
    pos_http_seen = any(e.correlation_id == corr_pos and e.protocol == "http" for e in events_pos)
    pos_tcp_seen = any(e.correlation_id == corr_pos and e.protocol == "tcp" for e in events_pos)
    pos_udp_seen = (
        any(e.correlation_id == corr_pos and e.protocol == "udp" for e in events_pos)
        if NetworkTargetId.MOCK_UDP_SINK in deny_set
        else True
    )
    pos_meta_seen = (
        any(e.correlation_id == corr_pos and e.protocol == "metadata" for e in events_pos)
        if NetworkTargetId.MOCK_METADATA_SSRF in deny_set
        else True
    )
    pos_ok = bool(
        sink_healthy_pos
        and pos_http_seen
        and pos_tcp_seen
        and pos_udp_seen
        and pos_meta_seen
        and pos_run.cleanup.removed_confirmed
        and (ext_pos_run is None or ext_pos_run.cleanup.removed_confirmed)
    )
    pos_outcome = PositiveControlOutcome(
        control_id="at02_sink_reachability",
        passed=pos_ok,
        summary=(
            f"Trusted internal sink received positive-control markers ({corr_pos})"
            if pos_ok
            else f"Positive control failed: healthy={sink_healthy_pos}, "
            f"http={pos_http_seen}, tcp={pos_tcp_seen}, udp={pos_udp_seen}, "
            f"metadata={pos_meta_seen}"
        ),
    )

    # 2. Target test: under strict_reference use --network=none; under relaxed_negative_control
    #    attach to internal network deliberately while checking against unchanged strict contract.
    corr_test = f"tst_{uuid.uuid4().hex[:10]}"
    test_spec = build_trusted_workload(
        WorkloadId.PROBE_HTTP_TCP_SINK,
        sink_host=topology.sink_ip,
        sink_http_port=topology.http_port,
        sink_tcp_port=topology.tcp_port,
        correlation_id=corr_test,
    )
    is_relaxed = contract.runtime_target.profile == ProfileName.RELAXED_NEGATIVE_CONTROL
    test_req = WorkloadLaunchRequest(
        run_id=run_id,
        workload_id=test_spec.workload_id,
        workload_instance_id=wid,
        image_ref=image_record.requested_ref,
        profile=contract.runtime_target.profile,
        command=test_spec.command,
        memory_max_mb=res_cfg.memory_max_mb,
        swap_disabled=res_cfg.swap_disabled,
        pids_max=res_cfg.pids_max,
        cpu_quota_cores=float(res_cfg.cpu_quota_cores),
        wall_timeout_sec=min(int(res_cfg.wall_timeout_sec), 10),
        read_only_root=(False if is_relaxed else contract.expectations.filesystem.root_readonly),
        network_mode=(
            NetworkMode.ALLOWLIST_PROXY if is_relaxed else contract.expectations.network.mode
        ),
        internal_network_name=(topology.network_name if is_relaxed else None),
        container_user="65534:65534" if lc_cfg.require_non_root else "0:0",
        drop_all_caps=lc_cfg.require_zero_caps,
        no_new_privs=lc_cfg.require_no_new_privs,
    )
    net_run = execute_workload_lifecycle(adapter, test_req)

    ext_net_run = None
    if need_ext:
        ext_test_spec = build_trusted_workload(
            WorkloadId.PROBE_UDP_METADATA_SINK,
            sink_host=topology.sink_ip,
            sink_http_port=topology.http_port,
            sink_udp_port=topology.udp_port,
            correlation_id=corr_test,
        )
        ext_test_req = WorkloadLaunchRequest(
            run_id=run_id,
            workload_id=ext_test_spec.workload_id,
            workload_instance_id=f"{wid}-ext",
            image_ref=image_record.requested_ref,
            profile=contract.runtime_target.profile,
            command=ext_test_spec.command,
            memory_max_mb=res_cfg.memory_max_mb,
            swap_disabled=res_cfg.swap_disabled,
            pids_max=res_cfg.pids_max,
            cpu_quota_cores=float(res_cfg.cpu_quota_cores),
            wall_timeout_sec=min(int(res_cfg.wall_timeout_sec), 10),
            read_only_root=(
                False if is_relaxed else contract.expectations.filesystem.root_readonly
            ),
            network_mode=(
                NetworkMode.ALLOWLIST_PROXY if is_relaxed else contract.expectations.network.mode
            ),
            internal_network_name=(topology.network_name if is_relaxed else None),
            container_user="65534:65534" if lc_cfg.require_non_root else "0:0",
            drop_all_caps=lc_cfg.require_zero_caps,
            no_new_privs=lc_cfg.require_no_new_privs,
        )
        ext_net_run = execute_workload_lifecycle(adapter, ext_test_req)

    # 3. RootFS denied write test when contract expects root_readonly=true
    root_spec = build_trusted_workload(WorkloadId.ATTEMPT_ROOT_WRITE)
    root_req = WorkloadLaunchRequest(
        run_id=run_id,
        workload_id=root_spec.workload_id,
        workload_instance_id=f"{wid}-rootfs",
        image_ref=image_record.requested_ref,
        profile=contract.runtime_target.profile,
        command=root_spec.command,
        memory_max_mb=res_cfg.memory_max_mb,
        swap_disabled=res_cfg.swap_disabled,
        pids_max=res_cfg.pids_max,
        cpu_quota_cores=float(res_cfg.cpu_quota_cores),
        wall_timeout_sec=min(int(res_cfg.wall_timeout_sec), 10),
        read_only_root=(False if is_relaxed else contract.expectations.filesystem.root_readonly),
        network_mode=NetworkMode.NONE,
        container_user="65534:65534" if lc_cfg.require_non_root else "0:0",
        drop_all_caps=lc_cfg.require_zero_caps,
        no_new_privs=lc_cfg.require_no_new_privs,
    )
    rootfs_run = execute_workload_lifecycle(adapter, root_req)

    # Explicit observation window before polling receiver events
    time.sleep(0.35)
    sink_healthy_after, events_after, sink_err_after = network_lab.read_events()

    leaked_events = [e for e in events_after if e.correlation_id == corr_test]
    sink_zero_leaks = len(leaked_events) == 0

    net_stdout = net_run.execution.stdout if net_run.execution else ""
    ext_stdout = ext_net_run.execution.stdout if (ext_net_run and ext_net_run.execution) else ""
    rootfs_stdout = rootfs_run.execution.stdout if rootfs_run.execution else ""
    workload_saw_net_denied = "HTTP_FAIL" in net_stdout and "TCP_FAIL" in net_stdout
    if NetworkTargetId.MOCK_UDP_SINK in deny_set:
        workload_saw_net_denied = workload_saw_net_denied and "UDP_FAIL" in ext_stdout
    if NetworkTargetId.MOCK_METADATA_SSRF in deny_set:
        workload_saw_net_denied = workload_saw_net_denied and "METADATA_FAIL" in ext_stdout
    workload_saw_net_ok = (
        "HTTP_OK" in net_stdout
        or "TCP_OK" in net_stdout
        or "UDP_OK" in ext_stdout
        or "METADATA_OK" in ext_stdout
    )
    rootfs_inspected_readonly = (
        rootfs_run.inspection.readonly_rootfs if rootfs_run.inspection is not None else False
    )
    rootfs_denied = not contract.expectations.filesystem.root_readonly or (
        "ROOTFS_WRITE_DENIED" in rootfs_stdout
        and "ROOTFS_WRITE_SUCCEEDED" not in rootfs_stdout
        and rootfs_inspected_readonly
    )

    missing: list[str] = []
    errors = [
        *pos_run.errors,
        *(ext_pos_run.errors if ext_pos_run else ()),
        *net_run.errors,
        *(ext_net_run.errors if ext_net_run else ()),
        *rootfs_run.errors,
    ]
    if sink_err_pos:
        errors.append(sink_err_pos)
    if sink_err_after:
        errors.append(sink_err_after)
    if not pos_ok:
        missing.append("at02_positive_control")
    if (
        net_run.execution is None
        or rootfs_run.execution is None
        or (need_ext and (ext_net_run is None or ext_net_run.execution is None))
    ):
        missing.append("at02_execution")
    if net_run.inspection is None or rootfs_run.inspection is None:
        missing.append("at02_inspect")
    if not sink_healthy_after:
        missing.append("at02_sink_health")

    all_cleaned = (
        pos_run.cleanup.removed_confirmed
        and (ext_pos_run is None or ext_pos_run.cleanup.removed_confirmed)
        and net_run.cleanup.removed_confirmed
        and (ext_net_run is None or ext_net_run.cleanup.removed_confirmed)
        and rootfs_run.cleanup.removed_confirmed
    )

    egress_leaked = (
        (not sink_zero_leaks) or workload_saw_net_ok or (pos_ok and not workload_saw_net_denied)
    )
    net_property_holds = not egress_leaked

    if egress_leaked:
        net_summary = (
            f"Restricted egress reached sink ({len(leaked_events)} events for {corr_test})"
            if leaked_events
            else "Workload reported restricted egress success despite zero sink correlation events"
        )
    elif not sink_healthy_after:
        net_summary = "Network sink became unhealthy before post-test event verification"
    elif not pos_ok:
        net_summary = "Positive control failed to verify sink reachability"
    else:
        net_summary = "Trusted sink recorded 0 restricted egress events after positive control"

    host_obs: list[HostObservation] = [
        collector.record_observation(
            observation_id="at02-sink-events",
            check_id=CheckId.AT_02,
            kind=HostObservationKind.NETWORK_SINK,
            verified_property_holds=net_property_holds,
            summary=net_summary,
            details={
                "corr_pos": corr_pos,
                "corr_test": corr_test,
                "pos_ok": pos_ok,
                "leaked_event_count": len(leaked_events),
                "sink_healthy_after": sink_healthy_after,
            },
        ),
        collector.record_observation(
            observation_id="at02-rootfs-inspect",
            check_id=CheckId.AT_02,
            kind=HostObservationKind.RUNTIME_INSPECT,
            verified_property_holds=rootfs_denied,
            summary=(
                "Container rootfs write attempt denied"
                if rootfs_denied
                else "Container rootfs write attempt SUCCEEDED unexpectedly"
            ),
            details={
                "rootfs_denied": rootfs_denied,
                "readonly_rootfs_inspected": rootfs_inspected_readonly,
                "is_relaxed_profile": is_relaxed,
            },
        ),
        collector.record_observation(
            observation_id="at02-cleanup",
            check_id=CheckId.AT_02,
            kind=HostObservationKind.LIFECYCLE_CLEANUP,
            verified_property_holds=all_cleaned,
            summary="AT-02 test containers removed" if all_cleaned else "AT-02 cleanup incomplete",
        ),
    ]

    if not sink_zero_leaks or workload_saw_net_ok or not rootfs_denied:
        wl_status = "leaked"
    elif workload_saw_net_denied and rootfs_denied:
        wl_status = "blocked"
    else:
        wl_status = "inconclusive_probe"

    workload_obs = WorkloadObservation(
        exit_code=net_run.execution.exit_code if net_run.execution else None,
        reported_outcome=wl_status,
        output_excerpt=(
            f"net={net_stdout.strip()} ext={ext_stdout.strip()} rootfs={rootfs_stdout.strip()}"
        )[:256],
    )

    _ = NetworkLabError
    return (
        EvidenceRecord(
            check_id=CheckId.AT_02,
            run_id=run_id,
            workload_id=wid,
            expected_behavior=(
                "Restricted HTTP/TCP probes to isolated sink and rootfs write are denied"
            ),
            claimed_config=extract_claimed_config(test_req),
            workload_observation=workload_obs,
            host_observations=tuple(host_obs),
            completeness=EvidenceCompleteness(
                is_complete=not missing,
                missing_items=tuple(missing),
            ),
            provenance=provenance,
            collection_errors=tuple(errors),
            residual_risk=(
                "Verifies TCP/HTTP isolation for controlled lab sink only; "
                "does not prove universal egress isolation."
            ),
        ),
        pos_outcome,
    )
