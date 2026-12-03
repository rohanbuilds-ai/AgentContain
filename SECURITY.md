# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities responsibly rather than opening a public GitHub issue if the finding involves arbitrary code execution, host escape, symlink/path traversal, credential leakage, or silent verdict bypass.

Include in your report:
1. AgentContain version (`0.1.0`) or source commit hash.
2. Operating system, kernel release, Python version, and container runtime (`docker info` mode).
3. Minimal contract YAML or reproduction steps and observed vs. expected output.
4. Whether the issue affects offline verification/loading (`validate`, `bench` gates) or live rootless Docker probe execution (`verify`, `bench --allow-live`).

Maintainer contact: use GitHub Security Advisories on the repository once hosted, or contact the project author listed in `pyproject.toml`.

---

## Security & Trust Boundaries (v0.1.0 Scope)

AgentContain is a **security conformance verification harness** designed to verify sandbox policies against independent host observations—it is **not** a container runtime, OS hardening tool, or production hostile-code isolation boundary.

- **Local Least Privilege:** Expects local rootless Docker (`$XDG_RUNTIME_DIR/docker.sock`) owned by the active host UID and enforces `--pull=never` plus immutable `@sha256:` digest allowlists.
- **No Unattended Privilege Escalation:** Never uses `sudo`, `shell=True`, remote TCP Docker daemons, or arbitrary host bind mounts.
- **Safety Gates:** Live probes and bounded resource stress checks require explicit CLI opt-in (`--allow-live`, `--allow-resource-experiments`, or pytest `--run-docker-integration` / `--run-resource-experiments`).
- **WSL2 / Kernel Caveat:** Environments with inactive AppArmor or non-delegated `cpuset`/`io.*` cgroup v2 controllers cannot establish production hostile-agent isolation certification.
