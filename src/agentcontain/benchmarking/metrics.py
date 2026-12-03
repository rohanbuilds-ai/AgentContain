"""Monotonic timing utilities, host environment inspection, and source checkpoint hashing."""

from __future__ import annotations

import hashlib
import os
import platform
import time
from pathlib import Path

from agentcontain.benchmarking.models import BenchmarkEnvironment
from agentcontain.runtime.capabilities import DockerCapabilityReport
from agentcontain.runtime.docker import ApprovedImageRecord


def elapsed_ms(start_ns: int, end_ns: int) -> float:
    """Return monotonic duration in milliseconds rounded cleanly to microsecond precision."""
    return round(max(0, end_ns - start_ns) / 1_000_000.0, 3)


def now_ns() -> int:
    """Return high-resolution monotonic clock timestamp in nanoseconds."""
    return time.perf_counter_ns()


def compute_source_checkpoint(src_root: Path | None = None) -> tuple[str, int]:
    """Compute a deterministic combined SHA-256 checkpoint over src/agentcontain Python files."""
    root = src_root or Path(__file__).resolve().parents[1]
    if not root.exists() or not root.is_dir():
        return hashlib.sha256(b"missing-source-root").hexdigest(), 0

    files = sorted(
        p for p in root.rglob("*.py") if "__pycache__" not in p.parts and not p.is_symlink()
    )
    digest = hashlib.sha256()
    for path in files:
        rel = path.relative_to(root).as_posix()
        file_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f"{rel}:{file_sha}\n".encode())
    return digest.hexdigest(), len(files)


def _read_proc_meminfo_mb(
    meminfo_path: Path = Path("/proc/meminfo"),
) -> tuple[int | None, int | None]:
    if os.name != "posix" or meminfo_path.is_symlink() or not meminfo_path.exists():
        return None, None
    try:
        raw = meminfo_path.read_text(encoding="utf-8")
    except OSError:
        return None, None
    total_mb: int | None = None
    avail_mb: int | None = None
    for line in raw.splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                total_mb = int(parts[1]) // 1024
        elif line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                avail_mb = int(parts[1]) // 1024
    return total_mb, avail_mb


def collect_benchmark_environment(
    *,
    capabilities: DockerCapabilityReport | None = None,
    image_record: ApprovedImageRecord | None = None,
    source_checkpoint: tuple[str, int] | None = None,
) -> BenchmarkEnvironment:
    """Collect sanitized host and Docker runtime metadata for benchmark provenance."""
    ckpt_sha, file_count = source_checkpoint or compute_source_checkpoint()
    mem_total_mb, mem_available_mb = _read_proc_meminfo_mb()
    runtime_mode = capabilities.runtime_mode.value if capabilities is not None else "unknown"
    return BenchmarkEnvironment(
        os_name=platform.system(),
        kernel_release=platform.release(),
        architecture=platform.machine(),
        cpu_count=os.cpu_count(),
        mem_total_mb=mem_total_mb,
        mem_available_mb=mem_available_mb,
        runtime_mode=runtime_mode,
        docker_version=capabilities.server_version if capabilities else None,
        cgroup_driver=capabilities.cgroup_driver if capabilities else None,
        cgroup_version=capabilities.cgroup_version if capabilities else None,
        image_ref=image_record.requested_ref if image_record else None,
        image_id=image_record.local_image_id if image_record else None,
        repo_digests=image_record.repo_digests if image_record else (),
        source_checkpoint_sha256=ckpt_sha,
        source_file_count=file_count,
    )
