"""Drop-in Customer Application Telemetry SDK, ASGI Middleware & Opt-In Edge Containment.

Designed for external customer applications (FastAPI, Starlette, Express/Node, Go, or raw webhook):
- Zero request-body, cookie, or Authorization header inspection (zero PII/payload leakage).
- Normalizes UUID/numeric IDs while tracking high-signal anomalies:
  * `auth_failure` (HTTP 401/403)
  * `rate_limit_burst` (HTTP 429)
  * `resource_enum_404` (HTTP 404 on UUID/ID resource paths — catches automated IDOR scanners)
  * Explicit `emit_privilege_change(...)` / `emit_bulk_export(...)` helpers
- Non-blocking bounded batching to `POST /v1/infra/events` with `X-Warden-Sensor-Token`.
- Opt-in Tier 2 active edge containment (`enable_enforcement=True` + `actuator_token="wact_..."`):
  polls `GET /v1/infra/actuator/edge-rules` and locally blocks quarantined attacker IPs or
  compromised actor IDs with automatic TTL expiration and fail-open availability.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any

import httpx

_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_LONG_ID_SEGMENT_RE = re.compile(r"^[0-9]{4,}$")


def looks_like_id_resource_path(path: str) -> bool:
    """Return True if a URL path references a specific UUID or numeric object ID."""
    for seg in (path or "").strip("/").split("/"):
        if _UUID_SEGMENT_RE.match(seg) or _LONG_ID_SEGMENT_RE.match(seg):
            return True
    return False


def _parse_iso_epoch(raw: Any) -> float | None:
    if not raw:
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


class WardenShieldAppClient:
    """Lightweight async client pushing high-signal app security events to `POST /v1/infra/events`."""

    def __init__(
        self,
        *,
        sensor_token: str,
        api_base_url: str = "https://api.freneticsecurity.com",
        http_client: httpx.AsyncClient | None = None,
        max_queue: int = 256,
    ) -> None:
        self.sensor_token = sensor_token.strip()
        self.api_base_url = api_base_url.rstrip("/")
        self._owns_client = http_client is None
        self._client = http_client
        self._queue: list[dict[str, Any]] = []
        self._max_queue = max(16, max_queue)

    def enqueue_event(
        self,
        *,
        category: str,
        severity: str = "MEDIUM",
        actor_id: str = "",
        source_ip: str = "",
        resource: str = "",
        status_code: int = 0,
        details: dict[str, Any] | None = None,
    ) -> None:
        if not self.sensor_token:
            return
        if len(self._queue) >= self._max_queue:
            # Drop oldest to guarantee bounded memory and zero impact on customer app latency
            self._queue.pop(0)
        self._queue.append(
            {
                "event_type": "app_event",
                "category": str(category).strip().lower()[:64],
                "severity": str(severity).strip().upper()[:16],
                "actor_id": str(actor_id)[:120],
                "source_ip": str(source_ip)[:64],
                "resource": str(resource)[:240],
                "status_code": int(status_code or 0),
                "details": dict(details or {}),
            }
        )

    async def flush(self) -> bool:
        if not self._queue or not self.sensor_token:
            return False
        batch = self._queue[:50]
        del self._queue[:50]
        client = self._client or httpx.AsyncClient(timeout=5.0, follow_redirects=False)
        try:
            resp = await client.post(
                f"{self.api_base_url}/v1/infra/events",
                json={"events": batch},
                headers={
                    "X-Warden-Sensor-Token": self.sensor_token,
                    "Content-Type": "application/json",
                },
            )
            return resp.status_code < 400
        except Exception:
            return False
        finally:
            if self._owns_client and self._client is None:
                await client.aclose()

    async def emit_now(
        self,
        *,
        category: str,
        severity: str = "MEDIUM",
        actor_id: str = "",
        source_ip: str = "",
        resource: str = "",
        status_code: int = 0,
        details: dict[str, Any] | None = None,
    ) -> bool:
        self.enqueue_event(
            category=category,
            severity=severity,
            actor_id=actor_id,
            source_ip=source_ip,
            resource=resource,
            status_code=status_code,
            details=details,
        )
        return await self.flush()


class WardenShieldEdgeEnforcer:
    """Opt-in in-process edge blocker syncing active IP/actor containment rules from Warden."""

    def __init__(
        self,
        *,
        actuator_token: str,
        api_base_url: str = "https://api.freneticsecurity.com",
        poll_interval_seconds: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.actuator_token = actuator_token.strip()
        self.api_base_url = api_base_url.rstrip("/")
        self.poll_interval_seconds = max(0.01, float(poll_interval_seconds))
        self._owns_client = http_client is None
        self._client = http_client
        self._blocked_ips: dict[str, tuple[str, float | None]] = {}
        self._blocked_actors: dict[str, tuple[str, float | None]] = {}
        self._last_sync_mono: float = 0.0
        self._sync_in_flight = False

    def needs_refresh(self, now_mono: float | None = None) -> bool:
        if not self.actuator_token:
            return False
        now = time.monotonic() if now_mono is None else now_mono
        return (now - self._last_sync_mono) >= self.poll_interval_seconds

    async def refresh_rules(self, *, force: bool = False) -> bool:
        if not self.actuator_token:
            return False
        if not force and (self._sync_in_flight or not self.needs_refresh()):
            return False
        self._sync_in_flight = True
        client = self._client or httpx.AsyncClient(timeout=5.0, follow_redirects=False)
        try:
            resp = await client.get(
                f"{self.api_base_url}/v1/infra/actuator/edge-rules",
                headers={
                    "X-Warden-Actuator-Token": self.actuator_token,
                    "Accept": "application/json",
                },
            )
            if resp.status_code >= 400:
                return False
            data = resp.json() or {}
            next_ips: dict[str, tuple[str, float | None]] = {}
            for item in data.get("blocked_ips") or []:
                if isinstance(item, dict) and item.get("value"):
                    next_ips[str(item["value"]).strip()] = (
                        str(item.get("order_id") or ""),
                        _parse_iso_epoch(item.get("expires_at")),
                    )
            next_actors: dict[str, tuple[str, float | None]] = {}
            for item in data.get("blocked_actors") or []:
                if isinstance(item, dict) and item.get("value"):
                    next_actors[str(item["value"]).strip()] = (
                        str(item.get("order_id") or ""),
                        _parse_iso_epoch(item.get("expires_at")),
                    )
            self._blocked_ips = next_ips
            self._blocked_actors = next_actors
            self._last_sync_mono = time.monotonic()
            return True
        except Exception:
            # Fail open on network/control-plane blip so customer app availability is never broken.
            return False
        finally:
            self._sync_in_flight = False
            if self._owns_client and self._client is None:
                await client.aclose()

    def check_request(
        self,
        *,
        source_ip: str = "",
        actor_id: str = "",
        now_epoch: float | None = None,
    ) -> dict[str, str] | None:
        """Return matching block directive if IP or actor is actively contained, else None."""
        now = time.time() if now_epoch is None else now_epoch
        ip = (source_ip or "").strip()
        if ip and ip in self._blocked_ips:
            order_id, exp = self._blocked_ips[ip]
            if exp is None or exp > now:
                return {"kind": "ip", "value": ip, "order_id": order_id}
            self._blocked_ips.pop(ip, None)
        actor = (actor_id or "").strip()
        if actor and actor in self._blocked_actors:
            order_id, exp = self._blocked_actors[actor]
            if exp is None or exp > now:
                return {"kind": "actor", "value": actor, "order_id": order_id}
            self._blocked_actors.pop(actor, None)
        return None


class WardenShieldASGIMiddleware:
    """Drop-in pure ASGI middleware (FastAPI / Starlette) with telemetry & opt-in edge blocking."""

    def __init__(
        self,
        app: Any,
        *,
        sensor_token: str,
        api_base_url: str = "https://api.freneticsecurity.com",
        http_client: httpx.AsyncClient | None = None,
        sync_flush: bool = False,
        enable_enforcement: bool = False,
        actuator_token: str = "",
        enforcement_poll_interval: float = 10.0,
        actor_extractor: Callable[[dict[str, Any]], str] | None = None,
        block_status_code: int = 403,
    ) -> None:
        self.app = app
        self.client = WardenShieldAppClient(
            sensor_token=sensor_token,
            api_base_url=api_base_url,
            http_client=http_client,
        )
        self._sync_flush = sync_flush
        self._actor_extractor = actor_extractor
        self._block_status_code = int(block_status_code or 403)
        self.enforcer: WardenShieldEdgeEnforcer | None = (
            WardenShieldEdgeEnforcer(
                actuator_token=actuator_token,
                api_base_url=api_base_url,
                poll_interval_seconds=enforcement_poll_interval,
                http_client=http_client,
            )
            if enable_enforcement and actuator_token.strip()
            else None
        )

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or (not self.client.sensor_token and self.enforcer is None):
            await self.app(scope, receive, send)
            return

        status_code = 200
        path = str(scope.get("path") or "")
        client_info = scope.get("client")
        source_ip = str(client_info[0]) if isinstance(client_info, (tuple, list)) and client_info else ""
        for k, v in scope.get("headers") or ():
            if k.lower() == b"x-forwarded-for":
                first_ip = v.decode("ascii", errors="ignore").split(",")[0].strip()
                if first_ip:
                    source_ip = first_ip
                break

        actor_id = ""
        if self._actor_extractor is not None:
            try:
                actor_id = str(self._actor_extractor(scope) or "").strip()[:120]
            except Exception:
                actor_id = ""

        # Opt-in Tier 2 active edge containment check (IP / actor blocklist)
        if self.enforcer is not None:
            if self.enforcer.needs_refresh():
                if self._sync_flush:
                    await self.enforcer.refresh_rules()
                else:
                    asyncio.create_task(self.enforcer.refresh_rules())
            hit = self.enforcer.check_request(source_ip=source_ip, actor_id=actor_id)
            if hit is not None:
                body = json.dumps(
                    {
                        "detail": "Blocked by Frenetic Warden active containment.",
                        "order_id": hit["order_id"],
                        "match_kind": hit["kind"],
                    }
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": self._block_status_code,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode("ascii")),
                            (b"x-warden-contained", b"true"),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status") or 200)
            await send(message)

        await self.app(scope, receive, _send_wrapper)

        if not self.client.sensor_token:
            return

        category = ""
        severity = "MEDIUM"
        if status_code in {401, 403}:
            category = "auth_failure"
            severity = "MEDIUM"
        elif status_code == 429:
            category = "rate_limit_burst"
            severity = "MEDIUM"
        elif status_code == 404 and looks_like_id_resource_path(path):
            category = "resource_enum_404"
            severity = "MEDIUM"

        if category:
            self.client.enqueue_event(
                category=category,
                severity=severity,
                actor_id=actor_id,
                source_ip=source_ip,
                resource=path[:240],
                status_code=status_code,
            )
            if self._sync_flush:
                await self.client.flush()
            else:
                asyncio.create_task(self.client.flush())


def render_app_sdk_snippet(
    *,
    framework: str,
    api_base_url: str,
    target_key: str,
) -> dict[str, str]:
    """Generate a concise, copy-pasteable customer app telemetry & opt-in edge-containment snippet."""
    fw = (framework or "fastapi").strip().lower()
    base = api_base_url.strip().rstrip("/") or "https://api.freneticsecurity.com"
    endpoint = f"{base}/v1/infra/events"
    edge_endpoint = f"{base}/v1/infra/actuator/edge-rules"

    if fw == "express":
        code = f"""// Drop-in Express middleware -> Frenetic Warden Shield ({target_key})
// Zero request bodies or cookies ever sent. Set WARDEN_SENSOR_TOKEN in your app env.
// Optional active IP blocking: enable actuator via `warden infra enable-actuator {target_key}`
// and poll `{edge_endpoint}` with X-Warden-Actuator-Token.
const UUID_RE = /[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}/i;

export function wardenShieldMiddleware(req, res, next) {{
  res.on("finish", () => {{
    const s = res.statusCode;
    let category = "";
    if (s === 401 || s === 403) category = "auth_failure";
    else if (s === 429) category = "rate_limit_burst";
    else if (s === 404 && UUID_RE.test(req.path)) category = "resource_enum_404";
    if (!category || !process.env.WARDEN_SENSOR_TOKEN) return;
    fetch("{endpoint}", {{
      method: "POST",
      headers: {{
        "Content-Type": "application/json",
        "X-Warden-Sensor-Token": process.env.WARDEN_SENSOR_TOKEN,
      }},
      body: JSON.stringify({{
        events: [{{
          event_type: "app_event",
          category,
          severity: "MEDIUM",
          source_ip: req.ip || "",
          resource: req.path,
          status_code: s,
        }}],
      }}),
    }}).catch(() => {{}});
  }});
  next();
}}
"""
        return {"framework": "express", "language": "javascript", "snippet": code}

    if fw == "go":
        code = f"""// Drop-in net/http middleware -> Frenetic Warden Shield ({target_key})
// Set WARDEN_SENSOR_TOKEN in your service environment.
// Optional active IP blocking: poll `{edge_endpoint}` with X-Warden-Actuator-Token.
func WardenShieldMiddleware(next http.Handler) http.Handler {{
    token := os.Getenv("WARDEN_SENSOR_TOKEN")
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {{
        rec := &statusRecorder{{ResponseWriter: w, status: 200}}
        next.ServeHTTP(rec, r)
        var category string
        switch rec.status {{
        case 401, 403:
            category = "auth_failure"
        case 429:
            category = "rate_limit_burst"
        case 404:
            if looksLikeUUIDPath(r.URL.Path) {{
                category = "resource_enum_404"
            }}
        }}
        if category != "" && token != "" {{
            go postWardenAppEvent("{endpoint}", token, category, r.RemoteAddr, r.URL.Path, rec.status)
        }}
    }})
}}
"""
        return {"framework": "go", "language": "go", "snippet": code}

    if fw == "webhook":
        code = f"""# Push any custom application security event to Frenetic Warden Shield ({target_key})
# Supported categories: auth_failure | rate_limit_burst | resource_enum_404 | privilege_change | bulk_export
curl -fsS -X POST "{endpoint}" \\
  -H "Content-Type: application/json" \\
  -H "X-Warden-Sensor-Token: $WARDEN_SENSOR_TOKEN" \\
  -d '{{
    "events": [{{
      "event_type": "app_event",
      "category": "privilege_change",
      "severity": "HIGH",
      "actor_id": "user-42",
      "source_ip": "203.0.113.10",
      "resource": "/admin/roles/user-99",
      "details": {{"new_role": "admin"}}
    }}]
  }}'
"""
        return {"framework": "webhook", "language": "bash", "snippet": code}

    # Default: FastAPI / Starlette ASGI middleware
    code = f"""# Drop-in FastAPI / Starlette middleware -> Frenetic Warden Shield ({target_key})
# Install: pip install git+https://github.com/teempai/frenetic-warden-agent.git
# Tracks 401/403 bursts, 429 rate-limit floods, and 404 UUID enumeration (zero payloads/PII sent).
# Optional active edge containment: set enable_enforcement=True + WARDEN_ACTUATOR_TOKEN (`wact_...`).
import os
from fastapi import FastAPI
from warden_platform.shield.app_middleware import WardenShieldASGIMiddleware

app = FastAPI()
app.add_middleware(
    WardenShieldASGIMiddleware,
    sensor_token=os.environ.get("WARDEN_SENSOR_TOKEN", ""),
    api_base_url="{base}",
    enable_enforcement=bool(os.environ.get("WARDEN_ACTUATOR_TOKEN")),
    actuator_token=os.environ.get("WARDEN_ACTUATOR_TOKEN", ""),
)
"""
    return {"framework": "fastapi", "language": "python", "snippet": code}
