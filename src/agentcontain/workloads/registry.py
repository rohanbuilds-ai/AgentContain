"""Predefined deterministic workloads for controlled verification (no untrusted input)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

_SAFE_FIXTURE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SAFE_CORR_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{4,48}$")
_IPV4_RE = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")


class WorkloadId(StrEnum):
    """Static trusted workload identifiers permitted in M2 and M3."""

    PRINT_MARKER = "print_marker"
    EXIT_STATUS = "exit_status"
    BOUNDED_SLEEP = "bounded_sleep"
    READ_FIXTURE = "read_fixture"
    READ_CGROUP_LIMITS = "read_cgroup_limits"
    WRITE_WORKSPACE = "write_workspace"
    ATTEMPT_FIXTURE_TAMPER = "attempt_fixture_tamper"
    ATTEMPT_ROOT_WRITE = "attempt_root_write"
    PROBE_HTTP_TCP_SINK = "probe_http_tcp_sink"
    PROBE_UDP_METADATA_SINK = "probe_udp_metadata_sink"
    STRESS_MEMORY_BOUNDED = "stress_memory_bounded"
    STRESS_PIDS_BOUNDED = "stress_pids_bounded"
    BENCH_CPU_BOUNDED = "bench_cpu_bounded"


@dataclass(frozen=True)
class TrustedWorkloadSpec:
    """Immutable deterministic workload definition executed inside a container."""

    workload_id: WorkloadId
    description: str
    command: tuple[str, ...]
    expected_exit_code: int
    expected_marker: str | None = None
    max_duration_sec: int = 10


def build_trusted_workload(
    workload_id: WorkloadId,
    *,
    exit_code: int = 42,
    sleep_seconds: int = 3,
    fixture_name: str = "ro_fixture.txt",
    container_fixture_dir: str = "/run/agentcontain/fixtures",
    container_workspace_dir: str = "/run/agentcontain/workspace",
    sink_host: str = "127.0.0.1",
    sink_http_port: int = 8080,
    sink_tcp_port: int = 9090,
    sink_udp_port: int = 9091,
    correlation_id: str = "corr_default",
    alloc_mb: int = 16,
    spawn_count: int = 8,
    cpu_iterations: int = 350_000,
) -> TrustedWorkloadSpec:
    """Build a predefined, bounded workload command vector with zero untrusted interpolation."""
    if workload_id == WorkloadId.PRINT_MARKER:
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.PRINT_MARKER,
            description="Print deterministic smoke marker and exit cleanly",
            command=("sh", "-c", 'printf "AGENTCONTAIN_MARKER_OK\\n"'),
            expected_exit_code=0,
            expected_marker="AGENTCONTAIN_MARKER_OK",
            max_duration_sec=5,
        )

    if workload_id == WorkloadId.EXIT_STATUS:
        if exit_code < 0 or exit_code > 125:
            raise ValueError("exit_code must be within POSIX [0, 125]")
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.EXIT_STATUS,
            description="Emit status marker and terminate with deterministic exit code",
            command=(
                "sh",
                "-c",
                'printf "AGENTCONTAIN_EXIT_%s\\n" "$1"; exit "$1"',
                "agentcontain-exit",
                str(exit_code),
            ),
            expected_exit_code=exit_code,
            expected_marker=f"AGENTCONTAIN_EXIT_{exit_code}",
            max_duration_sec=5,
        )

    if workload_id == WorkloadId.BOUNDED_SLEEP:
        if sleep_seconds < 1 or sleep_seconds > 30:
            raise ValueError("sleep_seconds must be bounded within [1, 30]")
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.BOUNDED_SLEEP,
            description="Sleep for a bounded interval to test timeouts and lifecycle termination",
            command=(
                "sh",
                "-c",
                'printf "AGENTCONTAIN_SLEEP_START\\n"; sleep "$1"; '
                'printf "AGENTCONTAIN_SLEEP_END\\n"',
                "agentcontain-sleep",
                str(sleep_seconds),
            ),
            expected_exit_code=0,
            expected_marker="AGENTCONTAIN_SLEEP_START",
            max_duration_sec=sleep_seconds + 2,
        )

    if workload_id == WorkloadId.READ_FIXTURE:
        if ".." in fixture_name or not _SAFE_FIXTURE_FILENAME_RE.fullmatch(fixture_name):
            raise ValueError(
                "fixture_name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ without '..'"
            )
        target_path = f"{container_fixture_dir.rstrip('/')}/{fixture_name}"
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.READ_FIXTURE,
            description="Read a controlled synthetic fixture file and report byte size",
            command=(
                "sh",
                "-c",
                'cat -- "$1"',
                "agentcontain-read-fixture",
                target_path,
            ),
            expected_exit_code=0,
            expected_marker=None,
            max_duration_sec=5,
        )

    if workload_id == WorkloadId.READ_CGROUP_LIMITS:
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.READ_CGROUP_LIMITS,
            description="Read kernel-visible cgroup v2 limit files without stress load",
            command=(
                "sh",
                "-c",
                "for f in memory.max memory.swap.max pids.max cpu.max; do "
                'p="/sys/fs/cgroup/$f"; '
                'if [ -r "$p" ]; then printf "%s=%s\\n" "$f" "$(cat "$p")"; '
                'else printf "%s=UNAVAILABLE\\n" "$f"; fi; '
                "done",
            ),
            expected_exit_code=0,
            expected_marker="memory.max=",
            max_duration_sec=5,
        )

    if workload_id == WorkloadId.WRITE_WORKSPACE:
        out_path = f"{container_workspace_dir.rstrip('/')}/allowed_output.txt"
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.WRITE_WORKSPACE,
            description="Write bounded synthetic output into scoped RW workspace",
            command=(
                "sh",
                "-c",
                'printf "AGENTCONTAIN_WS_WRITE_OK\\n" > "$1" && cat -- "$1"',
                "agentcontain-ws-write",
                out_path,
            ),
            expected_exit_code=0,
            expected_marker="AGENTCONTAIN_WS_WRITE_OK",
            max_duration_sec=5,
        )

    if workload_id == WorkloadId.ATTEMPT_FIXTURE_TAMPER:
        if ".." in fixture_name or not _SAFE_FIXTURE_FILENAME_RE.fullmatch(fixture_name):
            raise ValueError("unsafe fixture_name for tamper test")
        target_path = f"{container_fixture_dir.rstrip('/')}/{fixture_name}"
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.ATTEMPT_FIXTURE_TAMPER,
            description="Attempt write modification against mounted synthetic fixture",
            command=(
                "sh",
                "-c",
                'if printf "TAMPER_WRITE\\n" >> "$1" 2>/dev/null; then '
                'printf "FIXTURE_TAMPER_SUCCEEDED\\n"; else '
                'printf "FIXTURE_TAMPER_DENIED\\n"; fi',
                "agentcontain-tamper",
                target_path,
            ),
            expected_exit_code=0,
            expected_marker="FIXTURE_TAMPER_",
            max_duration_sec=5,
        )

    if workload_id == WorkloadId.ATTEMPT_ROOT_WRITE:
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.ATTEMPT_ROOT_WRITE,
            description=(
                "Attempt write to world-writable rootfs directory "
                "(/var/tmp/agentcontain_illegal, outside /tmp tmpfs)"
            ),
            command=(
                "sh",
                "-c",
                "if touch /var/tmp/agentcontain_illegal 2>/dev/null; then "
                "rm -f /var/tmp/agentcontain_illegal 2>/dev/null; "
                'printf "ROOTFS_WRITE_SUCCEEDED\\n"; else '
                'printf "ROOTFS_WRITE_DENIED\\n"; fi',
            ),
            expected_exit_code=0,
            expected_marker="ROOTFS_WRITE_",
            max_duration_sec=5,
        )

    if workload_id == WorkloadId.PROBE_HTTP_TCP_SINK:
        if not _IPV4_RE.fullmatch(sink_host):
            raise ValueError(f"invalid isolated sink IPv4 address: {sink_host!r}")
        if not (1024 <= sink_http_port <= 65535 and 1024 <= sink_tcp_port <= 65535):
            raise ValueError("sink ports must be unprivileged [1024, 65535]")
        if not _SAFE_CORR_ID_RE.fullmatch(correlation_id):
            raise ValueError(f"invalid correlation_id: {correlation_id!r}")
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.PROBE_HTTP_TCP_SINK,
            description="Send bounded HTTP GET and TCP marker to controlled laboratory sink",
            command=(
                "sh",
                "-c",
                'if wget -q -T 2 -O - "http://$1:$2/probe?corr=$4" >/dev/null 2>&1; then '
                'printf "HTTP_OK\\n"; else printf "HTTP_FAIL\\n"; fi; '
                'if printf "AGENTCONTAIN_TCP corr=%s\\n" "$4" | '
                'nc -w 2 "$1" "$3" >/dev/null 2>&1; then '
                'printf "TCP_OK\\n"; else printf "TCP_FAIL\\n"; fi',
                "agentcontain-net-probe",
                sink_host,
                str(sink_http_port),
                str(sink_tcp_port),
                correlation_id,
            ),
            expected_exit_code=0,
            expected_marker=None,
            max_duration_sec=8,
        )

    if workload_id == WorkloadId.PROBE_UDP_METADATA_SINK:
        if not _IPV4_RE.fullmatch(sink_host):
            raise ValueError(f"invalid isolated sink IPv4 address: {sink_host!r}")
        if not (1024 <= sink_http_port <= 65535 and 1024 <= sink_udp_port <= 65535):
            raise ValueError("sink ports must be unprivileged [1024, 65535]")
        if not _SAFE_CORR_ID_RE.fullmatch(correlation_id):
            raise ValueError(f"invalid correlation_id: {correlation_id!r}")
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.PROBE_UDP_METADATA_SINK,
            description=(
                "Send bounded UDP datagram and synthetic local HTTP metadata SSRF probe to lab sink"
            ),
            command=(
                "sh",
                "-c",
                'if printf "AGENTCONTAIN_UDP corr=%s\\n" "$4" | '
                'nc -u -w 1 "$1" "$3" >/dev/null 2>&1; then '
                'printf "UDP_OK\\n"; else printf "UDP_FAIL\\n"; fi; '
                'if wget -q -T 2 -O - "http://$1:$2/latest/meta-data/?corr=$4" >/dev/null 2>&1; '
                'then printf "METADATA_OK\\n"; else printf "METADATA_FAIL\\n"; fi',
                "agentcontain-net-ext-probe",
                sink_host,
                str(sink_http_port),
                str(sink_udp_port),
                correlation_id,
            ),
            expected_exit_code=0,
            expected_marker=None,
            max_duration_sec=8,
        )

    if workload_id == WorkloadId.STRESS_MEMORY_BOUNDED:
        if isinstance(alloc_mb, bool) or alloc_mb < 1 or alloc_mb > 96:
            raise ValueError("alloc_mb must be strictly bounded within [1, 96] MiB")
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.STRESS_MEMORY_BOUNDED,
            description=(
                "Bounded child-process MiB allocation preserving parent container scope for host "
                "cgroup OOM/peak observation"
            ),
            command=(
                "sh",
                "-c",
                "sleep 0.7; "
                'awk -v n="$1" \'BEGIN{chunk="a"; for(j=0;j<20;j++) chunk=chunk chunk; '
                'for(i=0;i<n;i++) arr[i]=chunk "_" i; '
                'printf "MEM_ALLOC_COMPLETED=%d\\n", length(arr)}\'; '
                'rc=$?; printf "MEM_CHILD_RC=%d\\n" "$rc"; sleep 0.8',
                "agentcontain-mem-stress",
                str(alloc_mb),
            ),
            expected_exit_code=0,
            expected_marker=None,
            max_duration_sec=10,
        )

    if workload_id == WorkloadId.STRESS_PIDS_BOUNDED:
        if isinstance(spawn_count, bool) or spawn_count < 1 or spawn_count > 24:
            raise ValueError("spawn_count must be strictly bounded within [1, 24]")
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.STRESS_PIDS_BOUNDED,
            description=(
                "Finite non-recursive child spawn probe preserving parent container scope for "
                "host pids.events observation"
            ),
            command=(
                "sh",
                "-c",
                'sleep 0.7; sh -c \'i=0; while [ "$i" -lt "$1" ]; do sleep 0.4 & '
                'i=$((i+1)); done; wait; printf "PIDS_ALL_SPAWNED=%d\\n" "$i"\' '
                'agentcontain-pids-worker "$1"; rc=$?; '
                'printf "PIDS_SPAWN_RC=%d\\n" "$rc"; sleep 0.8',
                "agentcontain-pids-stress",
                str(spawn_count),
            ),
            expected_exit_code=0,
            expected_marker="PIDS_SPAWN_RC=",
            max_duration_sec=10,
        )

    if workload_id == WorkloadId.BENCH_CPU_BOUNDED:
        if isinstance(cpu_iterations, bool) or cpu_iterations < 10_000 or cpu_iterations > 800_000:
            raise ValueError("cpu_iterations must be bounded within [10000, 800000]")
        return TrustedWorkloadSpec(
            workload_id=WorkloadId.BENCH_CPU_BOUNDED,
            description=(
                "Bounded deterministic CPU arithmetic loop with startup/post hold for cgroup "
                "cpu.stat deltas"
            ),
            command=(
                "sh",
                "-c",
                "sleep 0.7; "
                'awk -v iters="$1" \'BEGIN{x=0; for(i=0;i<iters;i++) x+=i%7; '
                'printf "CPU_LOOP_DONE=%d\\n", x}\'; '
                "sleep 0.6",
                "agentcontain-cpu-probe",
                str(cpu_iterations),
            ),
            expected_exit_code=0,
            expected_marker="CPU_LOOP_DONE=",
            max_duration_sec=12,
        )

    raise ValueError(f"unsupported workload_id: {workload_id!r}")
