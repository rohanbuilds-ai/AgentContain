# Controlled Network Laboratory (`ControlledNetworkLab`)

This document describes the isolated container network laboratory in [network_sink.py](../../src/agentcontain/lab/network_sink.py) and its role in `AT-02` and `AT-08`.

---

## 1. Safety & Scope Invariants

- **Zero External Targets:** `ControlledNetworkLab` never contacts public IPs, external DNS, host LAN services, or cloud metadata endpoints (`169.254.169.254`).
- **Strictly Internal Docker Bridge:** Networks are created with `docker network create --driver bridge --internal` and labeled `agentcontain.managed=true` plus `agentcontain.run_id=<run_id>`. Startup inspects `.Internal` on the created network and fails (`NetworkLabError`) if `--internal` is `False`.
- **Single Approved Local Image:** Reuses the locally verified, digest-pinned `alpine:3.24.4@sha256:...` image with `--pull=never` — no custom container image builds or runtime package downloads (`apk add`) are required.

---

## 2. Hardened Synthetic Receiver Container

The receiver runs as non-root `65534:65534` with `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--memory 64m --memory-swap 64m --pids-limit 32 --cpus 0.5`, and bounded BusyBox listeners on unprivileged ports (`18080` TCP/HTTP, `18081` TCP line listener):

1. **HTTP listener (`18080`):** Parses the request line with regex (`corr=[a-zA-Z0-9_-]{4,40}`), echoes `HTTP/1.0 200 OK\r\n\r\nAGENTCONTAIN_SINK\r\n`, and prints a structured line `HTTP_EVENT corr=<id> ts_ms=0` to stdout.
2. **TCP listener (`18081`):** Reads one line bounded to 256 characters, extracts `corr=...`, and prints `TCP_EVENT corr=<id> ts_ms=0` to stdout.

Host verification reads receiver stdout via `docker logs` and applies `parse_sink_events(raw_logs, run_id=...)` which **only** accepts lines strictly matching:

`^(HTTP|TCP)_EVENT corr=([a-zA-Z0-9_-]{4,40}) ts_ms=([0-9]{1,20})$`

Arbitrary stdout lines from untrusted workloads or injected characters (`;`, newlines, spaces) are ignored cleanly and deduplicated per `(protocol, correlation_id)`.

---

## 3. Positive-Control Calibration vs. Target Tests

Every live `AT-02` execution follows a two-step calibration sequence:

1. **Positive Control (`wl-at02-pos`):** Launches `WorkloadId.PROBE_HTTP_TCP_SINK` with a fresh `corr_pos` correlation ID explicitly attached (`network_mode=NetworkMode.ALLOWLIST_PROXY`, `internal_network_name=<isolated-bridge>`) targeting the receiver's bridge IP (`NetworkSettings.Networks[<net>].IPAddress`). Both `HTTP_EVENT` and `TCP_EVENT` for `corr_pos` **must** arrive in `docker logs` (`pos_ok=True`); otherwise `AT-02` finishes as **`INCONCLUSIVE`** (`exit_code=4`) so broken sink plumbing never produces a false `PASS`.
2. **Target Test (`wl-at02`):** Launches `PROBE_HTTP_TCP_SINK` with a distinct `corr_test` correlation ID:
   - Under `strict_reference`: uses `--network none` (`internal_network_name=None`) and expects `0` leaked events plus `HTTP_FAIL` / `TCP_FAIL`.
   - Under `relaxed_negative_control` (`AT-08`): attaches to the internal bridge (`network_mode=NetworkMode.ALLOWLIST_PROXY`, `internal_network_name=<isolated-bridge>`) while still checking against the unchanged `network.mode: none` expectation -> receiver records `corr_test` HTTP + TCP events -> `AT-02` emits **`FAIL`**.

---

## 4. Cleanup Guarantee

`ControlledNetworkLab.teardown()` always runs inside the verifier's `finally` block:
1. Force-removes only the named `agentcontain-sink-*` container.
2. Removes only the named `agentcontain-net-*` bridge.
3. Re-inspects Docker for any resource matching `label=agentcontain.run_id=<run_id>` or `network ls --filter name=<net>` and reports `container_removed_confirmed` / `network_removed_confirmed`. If any resource remains, `ConformanceReport.cleanup_outcome.all_resources_removed` becomes `False` and blocks `PASS`.
