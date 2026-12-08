"""Phase 3: Lightweight Cilium Tetragon JSON log bridge -> Warden Shield `/v1/infra/events`.

Runs as an unprivileged sidecar next to the Tetragon DaemonSet on each UKS node:
- Tails Tetragon's JSON export file (`/var/run/cilium/tetragon/tetragon.log`), handling rotation.
- Filters events locally with `parse_tetragon_event` so benign traffic generates zero API calls.
- Sends periodic sensor heartbeats and batched runtime security alerts over HTTP(S) authenticated
  with `X-Warden-Sensor-Token`.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

import httpx

from warden_platform.shield.ebpf_parser import parse_tetragon_event_raw

logger = logging.getLogger("warden_platform.shield.tetragon_bridge")


def _build_heartbeat_payload(
    *,
    node_name: str,
    sensor_version: str,
    enforcement_mode: str,
    policies_loaded: list[str],
) -> dict[str, Any]:
    return {
        "event_type": "heartbeat",
        "node_name": node_name,
        "sensor_version": sensor_version,
        "enforcement_mode": enforcement_mode,
        "policies_loaded": policies_loaded,
    }


def filter_raw_tetragon_lines(
    lines: list[str],
    *,
    node_name: str = "",
    watch_namespaces: set[str] | None = None,
    sandbox_namespaces: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Parse raw JSON lines from Tetragon export log, keeping only security-relevant events."""
    matched: list[dict[str, Any]] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        if node_name and not obj.get("node_name"):
            obj["node_name"] = node_name
        parsed = parse_tetragon_event_raw(
            obj, watch_namespaces=watch_namespaces, sandbox_namespaces=sandbox_namespaces
        )
        if parsed is not None and parsed.get("kind") == "alert":
            matched.append(obj)
    return matched


class TetragonBridge:
    """Synchronous low-memory tailer + HTTP forwarder for Cilium Tetragon JSON export logs."""

    def __init__(
        self,
        *,
        api_base_url: str,
        sensor_token: str,
        log_path: Path,
        node_name: str = "",
        sensor_version: str = "tetragon-v1.3.0",
        enforcement_mode: str = "audit",
        policies_loaded: list[str] | None = None,
        watch_namespaces: set[str] | None = None,
        sandbox_namespaces: set[str] | None = None,
        heartbeat_interval_seconds: float = 120.0,
        poll_interval_seconds: float = 1.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.api_base_url = api_base_url.rstrip("/")
        self.sensor_token = sensor_token.strip()
        self.log_path = log_path
        self.node_name = node_name or os.uname().nodename
        self.sensor_version = sensor_version
        self.enforcement_mode = enforcement_mode
        self.policies_loaded = policies_loaded or []
        self.watch_namespaces = watch_namespaces
        self.sandbox_namespaces = sandbox_namespaces
        self.heartbeat_interval_seconds = max(15.0, heartbeat_interval_seconds)
        self.poll_interval_seconds = max(0.2, poll_interval_seconds)
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(timeout=15.0)
        self._stop = False
        self._inode: int | None = None
        self._offset: int = 0
        self._last_heartbeat: float = 0.0

    def request_stop(self) -> None:
        self._stop = True

    def post_events(self, events: list[dict[str, Any]]) -> bool:
        if not events or not self.sensor_token:
            return False
        url = f"{self.api_base_url}/v1/infra/events"
        try:
            resp = self._client.post(
                url,
                json={"events": events},
                headers={
                    "X-Warden-Sensor-Token": self.sensor_token,
                    "Content-Type": "application/json",
                },
            )
            if resp.status_code >= 400:
                logger.warning("Warden Shield rejected event batch: HTTP %s", resp.status_code)
                return False
            return True
        except Exception as exc:
            logger.warning("Failed posting Tetragon events to %s: %s", url, type(exc).__name__)
            return False

    def read_new_lines(self) -> list[str]:
        if not self.log_path.is_file():
            return []
        try:
            st = self.log_path.stat()
        except OSError:
            return []

        if self._inode is None:
            # On initial startup, start from end of existing log to avoid replaying stale history.
            self._inode = st.st_ino
            self._offset = st.st_size
            return []

        if st.st_ino != self._inode or st.st_size < self._offset:
            # File rotated or truncated
            self._inode = st.st_ino
            self._offset = 0

        if st.st_size == self._offset:
            return []

        lines: list[str] = []
        try:
            with self.log_path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._offset)
                for line in fh:
                    if not line.endswith("\n"):
                        # Partial write in progress; wait for newline next tick
                        break
                    lines.append(line)
                    self._offset += len(line.encode("utf-8", errors="replace"))
        except OSError:
            return []
        return lines

    def tick(self, *, now: float | None = None) -> dict[str, int]:
        ts = time.monotonic() if now is None else now
        sent_heartbeats = 0
        sent_alerts = 0

        if ts - self._last_heartbeat >= self.heartbeat_interval_seconds or self._last_heartbeat == 0.0:
            hb = _build_heartbeat_payload(
                node_name=self.node_name,
                sensor_version=self.sensor_version,
                enforcement_mode=self.enforcement_mode,
                policies_loaded=self.policies_loaded,
            )
            if self.post_events([hb]):
                sent_heartbeats = 1
                self._last_heartbeat = ts

        raw_lines = self.read_new_lines()
        if raw_lines:
            alerts = filter_raw_tetragon_lines(
                raw_lines,
                node_name=self.node_name,
                watch_namespaces=self.watch_namespaces,
                sandbox_namespaces=self.sandbox_namespaces,
            )
            for i in range(0, len(alerts), 50):
                batch = alerts[i : i + 50]
                if self.post_events(batch):
                    sent_alerts += len(batch)

        return {"heartbeats": sent_heartbeats, "alerts": sent_alerts}

    def run_forever(self) -> None:
        logger.info(
            "Starting Warden Tetragon eBPF bridge (node=%s, log=%s, api=%s)",
            self.node_name,
            self.log_path,
            self.api_base_url,
        )
        try:
            if not self.sensor_token:
                logger.info(
                    "WARDEN_SENSOR_TOKEN is not set; standing by cleanly until configured."
                )
                while not self._stop:
                    time.sleep(5.0)
                return

            while not self._stop:
                self.tick()
                time.sleep(self.poll_interval_seconds)
        finally:
            if self._owns_client:
                self._client.close()


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("WARDEN_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    policies_raw = os.environ.get(
        "WARDEN_EBPF_POLICIES",
        "warden-unexpected-exec,warden-sensitive-file-read,warden-sandbox-egress-attempt",
    )
    ns_raw = os.environ.get("WARDEN_WATCH_NAMESPACES", "")
    watch_ns = {n.strip() for n in ns_raw.split(",") if n.strip()} or None
    sbx_raw = os.environ.get("WARDEN_SANDBOX_NAMESPACE", "").strip()
    sandbox_ns = {sbx_raw} if sbx_raw else None
    bridge = TetragonBridge(
        api_base_url=os.environ.get(
            "WARDEN_API_BASE_URL", "https://api.freneticsecurity.com"
        ),
        sensor_token=os.environ.get("WARDEN_SENSOR_TOKEN", ""),
        log_path=Path(os.environ.get("TETRAGON_LOG_PATH", "/var/run/cilium/tetragon/tetragon.log")),
        node_name=os.environ.get("NODE_NAME", ""),
        sensor_version=os.environ.get("TETRAGON_VERSION", "tetragon-v1.6.0"),
        enforcement_mode=os.environ.get("WARDEN_EBPF_ENFORCEMENT_MODE", "audit"),
        policies_loaded=[p.strip() for p in policies_raw.split(",") if p.strip()],
        watch_namespaces=watch_ns,
        sandbox_namespaces=sandbox_ns,
        heartbeat_interval_seconds=float(os.environ.get("HEARTBEAT_INTERVAL_SECONDS", "120")),
    )

    def _handle_sig(_signum: int, _frame: Any) -> None:
        bridge.request_stop()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    bridge.run_forever()


if __name__ == "__main__":
    main()
