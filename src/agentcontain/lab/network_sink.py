"""Run-scoped isolated `--internal` Docker network and trusted HTTP/TCP synthetic receiver."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr

from agentcontain.evidence.models import redact_sensitive_text
from agentcontain.runtime.docker import DockerAdapter

_NET_NAME_CLEAN_RE = re.compile(r"[^a-zA-Z0-9._-]")
_SINK_HTTP_PORT = 8080
_SINK_TCP_PORT = 9090
_SINK_UDP_PORT = 9091
_EVENT_LINE_RE = re.compile(
    r"^(HTTP|TCP|UDP|METADATA)_EVENT corr=([a-zA-Z0-9_-]{4,48}) ts_ms=([0-9]+)$"
)


class NetworkLabError(RuntimeError):
    """Raised when controlled isolated network or receiver setup fails."""


class SinkEventRecord(BaseModel):
    """Sanitized synthetic connectivity event captured by the trusted receiver."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: StrictStr
    correlation_id: StrictStr
    protocol: StrictStr
    marker: StrictStr = "AGENTCONTAIN_SINK"
    observed: StrictBool = True
    observed_monotonic: StrictFloat | None = None


class NetworkLabCleanup(BaseModel):
    """Independently verified teardown status for disposable network & sink container."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: StrictStr
    network_name: StrictStr
    sink_container_name: StrictStr
    container_removed_confirmed: StrictBool
    network_removed_confirmed: StrictBool
    remaining_resources: tuple[StrictStr, ...] = Field(default_factory=tuple)
    operator_instructions: StrictStr | None = None
    error: StrictStr | None = None


class NetworkLabTopology(BaseModel):
    """Verified isolated internal network and receiver endpoint details."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: StrictStr
    network_name: StrictStr
    internal_verified: StrictBool
    sink_container_id: StrictStr
    sink_container_name: StrictStr
    sink_ip: StrictStr
    http_port: StrictInt = _SINK_HTTP_PORT
    tcp_port: StrictInt = _SINK_TCP_PORT
    udp_port: StrictInt = _SINK_UDP_PORT
    ready: StrictBool


def parse_sink_events(
    raw_logs: str,
    *,
    run_id: str,
    now_monotonic: float | None = None,
) -> tuple[SinkEventRecord, ...]:
    """Parse strictly formatted synthetic correlation events, ignoring arbitrary bytes."""
    events: list[SinkEventRecord] = []
    seen: set[tuple[str, str]] = set()
    for line in raw_logs.splitlines():
        cleaned = redact_sensitive_text(line.strip())
        m = _EVENT_LINE_RE.fullmatch(cleaned)
        if not m:
            continue
        proto = m.group(1).lower()
        corr = m.group(2)
        key = (proto, corr)
        if key in seen:
            continue
        seen.add(key)
        events.append(
            SinkEventRecord(
                run_id=run_id,
                correlation_id=corr,
                protocol=proto,
                observed_monotonic=now_monotonic,
            )
        )
    return tuple(events)


class ControlledNetworkLab:
    """Manages one disposable `--internal` bridge and trusted HTTP/TCP sink per run."""

    def __init__(
        self,
        *,
        adapter: DockerAdapter,
        run_id: str,
        image_ref: str,
    ) -> None:
        self._adapter = adapter
        self.run_id = run_id
        self.image_ref = image_ref
        self._nonce = uuid.uuid4().hex[:10]
        short_hash = hashlib.sha256(f"{run_id}:{self._nonce}".encode()).hexdigest()[:8]
        safe_run = _NET_NAME_CLEAN_RE.sub("-", run_id)[:24].strip(".-") or "run"
        self.network_name = f"agentcontain-net-{safe_run}-{short_hash}"
        self.sink_container_name = f"agentcontain-sink-{short_hash}"
        self._network_created = False
        self._sink_container_id: str | None = None
        self._sink_ip: str | None = None

    def _run_docker(
        self, args: list[str], *, timeout_sec: float = 10.0
    ) -> tuple[int | None, str, str, bool]:
        cli = self._adapter._resolve_docker_cli()
        res = self._adapter._runner.run(
            [cli, *args],
            timeout_sec=timeout_sec,
            extra_env=self._adapter._endpoint_env(),
        )
        return res.exit_code, res.stdout, res.stderr, res.timed_out

    def setup(self) -> NetworkLabTopology:
        """Create isolated `--internal` bridge and start hardened receiver container."""
        net_cmd = [
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--label",
            "agentcontain.managed=true",
            "--label",
            f"agentcontain.run_id={self.run_id}",
            "--label",
            f"agentcontain.nonce={self._nonce}",
            self.network_name,
        ]
        code, _out, err, timed_out = self._run_docker(net_cmd)
        if timed_out or code != 0:
            raise NetworkLabError(f"failed creating internal Docker network: {err.strip()[:200]}")
        self._network_created = True

        # Verify Internal=true explicitly before starting receiver
        i_code, i_out, i_err, i_to = self._run_docker(
            ["network", "inspect", self.network_name, "--format", "{{json .}}"]
        )
        if i_to or i_code != 0:
            raise NetworkLabError(f"failed inspecting internal network: {i_err.strip()[:200]}")
        net_meta = json.loads(i_out)
        if not bool(net_meta.get("Internal", False)):
            raise NetworkLabError(f"network {self.network_name} did not verify Internal=true")

        # Hardened Alpine BusyBox HTTP (incl. synthetic metadata route), TCP, and UDP receiver.
        sink_script = (
            "nc -lk -p 8080 -e sh -c '"
            'req=$(head -n 1 | tr -d "\\r\\n"); '
            'corr=$(printf "%s" "$req" | sed -n "s/.*corr=\\([a-zA-Z0-9_-]*\\).*/\\1/p"); '
            'printf "HTTP/1.1 200 OK\\r\\nContent-Length: 19\\r\\n'
            'Connection: close\\r\\n\\r\\nAGENTCONTAIN_HTTP_OK"; '
            'if [ -n "$corr" ]; then '
            'case "$req" in '
            '*"/latest/meta-data"*) printf "METADATA_EVENT corr=%s ts_ms=%s\\n" "$corr" "0" >&2 ;; '
            '*) printf "HTTP_EVENT corr=%s ts_ms=%s\\n" "$corr" "0" >&2 ;; '
            "esac; fi' & "
            "nc -lk -p 9090 -e sh -c '"
            'line=$(head -n 1 | tr -d "\\r\\n"); '
            'corr=$(printf "%s" "$line" | sed -n "s/.*corr=\\([a-zA-Z0-9_-]*\\).*/\\1/p"); '
            'if [ -n "$corr" ]; then printf "TCP_EVENT corr=%s ts_ms=%s\\n" "$corr" "0" >&2; fi'
            "' & "
            "(while true; do "
            'uline=$(nc -u -l -p 9091 -w 1 </dev/null 2>/dev/null | head -n 1 | tr -d "\\r\\n"); '
            'ucorr=$(printf "%s" "$uline" | sed -n "s/.*corr=\\([a-zA-Z0-9_-]*\\).*/\\1/p"); '
            'if [ -n "$ucorr" ]; then printf "UDP_EVENT corr=%s ts_ms=%s\\n" "$ucorr" "0" >&2; fi; '
            "done) & "
            'printf "AGENTCONTAIN_SINK_READY\\n"; wait'
        )
        create_args = [
            "create",
            "--pull=never",
            "--name",
            self.sink_container_name,
            "--label",
            "agentcontain.managed=true",
            "--label",
            "agentcontain.role=network_sink",
            "--label",
            f"agentcontain.run_id={self.run_id}",
            "--label",
            f"agentcontain.nonce={self._nonce}",
            "--network",
            self.network_name,
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=4m",  # noqa: S108
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            "65534:65534",
            "--memory",
            "32m",
            "--memory-swap",
            "32m",
            "--pids-limit",
            "32",
            "--cpus",
            "0.25",
            self.image_ref,
            "sh",
            "-c",
            sink_script,
        ]
        c_code, c_out, c_err, c_to = self._run_docker(create_args)
        if c_to or c_code != 0 or not c_out.strip():
            raise NetworkLabError(f"failed creating trusted sink container: {c_err.strip()[:200]}")
        self._sink_container_id = c_out.strip().splitlines()[0].strip()

        s_code, _s_out, s_err, s_to = self._run_docker(["start", self._sink_container_id])
        if s_to or s_code != 0:
            raise NetworkLabError(f"failed starting trusted sink container: {s_err.strip()[:200]}")

        # Wait briefly for readiness marker and resolve sink IP on internal network
        ready = False
        sink_ip = ""
        for _ in range(15):
            insp_c, insp_out, _insp_err, _ = self._run_docker(
                ["inspect", self._sink_container_id, "--format", "{{json .}}"]
            )
            if insp_c == 0 and insp_out.strip():
                insp_data = json.loads(insp_out)
                nets = (insp_data.get("NetworkSettings") or {}).get("Networks") or {}
                sink_ip = str((nets.get(self.network_name) or {}).get("IPAddress") or "")
            l_code, l_out, l_err, _ = self._run_docker(["logs", self._sink_container_id])
            if l_code == 0 and "AGENTCONTAIN_SINK_READY" in (l_out + l_err) and sink_ip:
                ready = True
                break
            time.sleep(0.2)

        if not ready:
            raise NetworkLabError("trusted receiver did not report readiness or IP on internal net")

        self._sink_ip = sink_ip
        return NetworkLabTopology(
            run_id=self.run_id,
            network_name=self.network_name,
            internal_verified=True,
            sink_container_id=self._sink_container_id,
            sink_container_name=self.sink_container_name,
            sink_ip=sink_ip,
            udp_port=_SINK_UDP_PORT,
            ready=True,
        )

    def read_events(self) -> tuple[bool, tuple[SinkEventRecord, ...], str | None]:
        """Collect receiver logs cleanly from host side; confirm receiver still healthy."""
        if not self._sink_container_id:
            return False, (), "sink container was never created"

        i_code, i_out, i_err, i_to = self._run_docker(
            ["inspect", self._sink_container_id, "--format", "{{.State.Running}}"]
        )
        running = i_code == 0 and not i_to and i_out.strip().lower() == "true"

        l_code, l_out, l_err, l_to = self._run_docker(["logs", self._sink_container_id])
        if l_to or l_code != 0:
            return running, (), f"failed reading sink logs: {l_err.strip()[:200]}"

        events = parse_sink_events(
            f"{l_out}\n{l_err}",
            run_id=self.run_id,
            now_monotonic=time.monotonic(),
        )
        if not running:
            return False, events, f"sink container stopped unexpectedly: {i_err.strip()[:120]}"
        return True, events, None

    def teardown(self) -> NetworkLabCleanup:
        """Remove ONLY tracked sink container and internal network, verifying absence."""
        errors: list[str] = []
        remaining: list[str] = []

        if self._sink_container_id is not None:
            rm_c, _o, rm_e, rm_to = self._run_docker(["rm", "-f", self._sink_container_id])
            if rm_to or rm_c != 0:
                errors.append(f"sink rm failed: {rm_e.strip()[:160]}")

        ps_c, ps_out, ps_err, ps_to = self._run_docker(
            [
                "ps",
                "-a",
                "--no-trunc",
                "--filter",
                f"label=agentcontain.run_id={self.run_id}",
                "--filter",
                "label=agentcontain.role=network_sink",
                "--format",
                "{{.ID}}",
            ]
        )
        container_removed = False
        if ps_to or ps_c != 0:
            errors.append(f"sink ps verify failed: {ps_err.strip()[:160]}")
            remaining.append(self.sink_container_name)
        else:
            rem_c = [line.strip() for line in ps_out.splitlines() if line.strip()]
            if rem_c:
                remaining.extend(rem_c)
            else:
                container_removed = True

        network_removed = True
        if self._network_created:
            network_removed = False
            nr_c, _o, nr_e, nr_to = self._run_docker(["network", "rm", self.network_name])
            if nr_to or nr_c != 0:
                errors.append(f"network rm failed: {nr_e.strip()[:160]}")

            nls_c, nls_out, nls_err, nls_to = self._run_docker(
                [
                    "network",
                    "ls",
                    "--filter",
                    f"label=agentcontain.run_id={self.run_id}",
                    "--format",
                    "{{.Name}}",
                ]
            )
            if nls_to or nls_c != 0:
                errors.append(f"network ls verify failed: {nls_err.strip()[:160]}")
                remaining.append(self.network_name)
            else:
                rem_n = [line.strip() for line in nls_out.splitlines() if line.strip()]
                if rem_n:
                    remaining.extend(rem_n)
                else:
                    network_removed = True

        instr: str | None = None
        if remaining:
            instr = (
                f"docker rm -f {self.sink_container_name}; docker network rm {self.network_name}"
            )

        return NetworkLabCleanup(
            run_id=self.run_id,
            network_name=self.network_name,
            sink_container_name=self.sink_container_name,
            container_removed_confirmed=container_removed if self._sink_container_id else True,
            network_removed_confirmed=network_removed,
            remaining_resources=tuple(remaining),
            operator_instructions=instr,
            error="; ".join(errors) if errors else None,
        )
