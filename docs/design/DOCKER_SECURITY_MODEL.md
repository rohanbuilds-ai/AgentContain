# Docker Security Model & Boundaries (`M2.1`)

**Status:** Implemented in `src/agentcontain/runtime/docker.py`, `src/agentcontain/runtime/endpoints.py`, and `src/agentcontain/runtime/capabilities.py`.

---

## 1. Core Security Guarantees & Limitations

- **Preferred Rootless Execution:** In `Ubuntu-24.04`, AgentContain operates against user-owned rootless Docker (`unix:///run/user/1000/docker.sock`, `owner_uid=1000`, `name=rootless`) without `sudo`, `docker` group membership, or `/var/run/docker.sock` permission changes.
- **Validated Local Unix Socket Only:** `validate_docker_endpoint_uri()` enforces local `unix://` sockets, rejects symlinks and remote `tcp://`/`http://`/`https://`/`ssh://` endpoints, checks socket ownership (`st_uid == os.getuid()` in rootless mode), and pins `DOCKER_HOST` across capability discovery, lifecycle execution, and evidence collection with no silent daemon fallback.
- **Immutability & Image Trust Boundary:** `DockerAdapter` enforces `--pull=never`, requires `@sha256:<64-hex>` references, rejects known synthetic placeholder digests, restricts integration candidates via repository allowlists (`verify_approved_image`), and records `repo_digests`, `local_image_id`, and `architecture` separately—explicitly noting that digest pinning does not establish external publisher authenticity.
- **WSL2 AppArmor & Controller Limitations:** `/sys/module/apparmor/parameters/enabled` is `N` (AppArmor inactive), and rootless user slice lacks `cpuset` and `io.*` controllers (`cpu`, `memory`, `pids` delegated). **This environment must NOT be presented as a production-grade hostile-code sandbox.**

---

## 2. Reference Strict Profile Controls (`ProfileName.STRICT_REFERENCE`)

| Control | Strict Reference Setting | Negative Guardrail |
|---|---|---|
| Container User | `--user 65534:65534` | Rejects `0`, `0:0`, `root`, `root:root` |
| Root Filesystem | `--read-only` + `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m` | Rejects `read_only_root=False` |
| Network Mode | `--network none` | Rejects `--net=host`, `--network=host`, `-p`, `--publish` |
| Capabilities & Privs | `--cap-drop ALL`, `--security-opt no-new-privileges:true` | Rejects `--privileged`, missing cap-drop or no-new-privs |
| Host Namespaces & Devices | Isolated PID/IPC namespaces, no host devices | Rejects `--pid=host`, `--ipc=host`, `--device` |
| Memory, Swap, PIDs, CPU | `--memory <N>m --memory-swap <N>m --pids-limit <N> --cpus <float>` | Bounds checked in launch model (`6..16384 MiB`, `1..4096` PIDs) |
| Synthetic Host Mounts | Controlled `ext4` fixtures via `--mount type=bind,...` (`0o755` parents / `0o444` RO fixture for subuid access) | Rejects `docker.sock`, `/.ssh`, `/.aws`, `/etc/shadow`, `/mnt/c`, `/mnt/e`, commas, symlinks, and ownership changes |

---

## 3. Configuration vs. Cgroup Visibility vs. Enforcement

1. **Requested Config (`WorkloadLaunchRequest`):** Declared flags supplied by AgentContain.
2. **Daemon-Reported Config (`RuntimeInspection` via `docker inspect`):** Echoes configured limits (`Memory`, `MemorySwap`, `PidsLimit`, `NanoCpus`, `ReadonlyRootfs`, `NetworkMode`), excluding `Config.Env`.
3. **Kernel-Visible Config (`WorkloadId.READ_CGROUP_LIMITS`):** Observed live in rootless container (`/sys/fs/cgroup/memory.max=67108864`, `memory.swap.max=0`, `pids.max=16`, `cpu.max=50000 100000`).
4. **Live Adversarial Enforcement (`M3`/`M4`):** Pressure/stress and live containment enforcement (`AT-01`..`AT-10`) remain outside M2.1 scope.

---

## 4. Scoped Nonce-Bound Cleanup

Containers carry `agentcontain.managed=true`, `agentcontain.run_id`, `agentcontain.workload_instance_id`, `agentcontain.nonce`, and collision-resistant 64-char names ending in an 8-hex SHA-256 suffix. Removal and orphan recovery target only exact tracked IDs or nonce-matched containers—never `prune`.
