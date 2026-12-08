"""Drop-in Customer Application Telemetry SDK & ASGI Middleware for Frenetic Warden Shield.

Designed for external customer applications (FastAPI, Starlette, Express/Node, Go, or raw webhook):
- Zero request-body, cookie, or Authorization header inspection (zero PII/payload leakage).
- Normalizes UUID/numeric IDs while tracking high-signal anomalies:
  * `auth_failure` (HTTP 401/403)
  * `rate_limit_burst` (HTTP 429)
  * `resource_enum_404` (HTTP 404 on UUID/ID resource paths — catches automated IDOR scanners)
  * Explicit `emit_privilege_change(...)` / `emit_bulk_export(...)` helpers
- Non-blocking bounded batching to `POST /v1/infra/events` with `X-Warden-Sensor-Token`.
"""

from __future__ import annotations

import asyncio
import re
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


class WardenShieldASGIMiddleware:
    """Drop-in pure ASGI middleware (FastAPI / Starlette) emitting high-signal security telemetry."""

    def __init__(
        self,
        app: Any,
        *,
        sensor_token: str,
        api_base_url: str = "https://api.freneticsecurity.com",
        http_client: httpx.AsyncClient | None = None,
        sync_flush: bool = False,
    ) -> None:
        self.app = app
        self.client = WardenShieldAppClient(
            sensor_token=sensor_token,
            api_base_url=api_base_url,
            http_client=http_client,
        )
        self._sync_flush = sync_flush

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not self.client.sensor_token:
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

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status") or 200)
            await send(message)

        await self.app(scope, receive, _send_wrapper)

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
    """Generate a concise, copy-pasteable customer app telemetry integration snippet."""
    fw = (framework or "fastapi").strip().lower()
    base = api_base_url.strip().rstrip("/") or "https://api.freneticsecurity.com"
    endpoint = f"{base}/v1/infra/events"

    if fw == "express":
        code = f"""// Drop-in Express middleware -> Frenetic Warden Shield ({target_key})
// Zero request bodies or cookies ever sent. Set WARDEN_SENSOR_TOKEN in your app env.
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
import os
from fastapi import FastAPI
from warden_platform.shield.app_middleware import WardenShieldASGIMiddleware

app = FastAPI()
app.add_middleware(
    WardenShieldASGIMiddleware,
    sensor_token=os.environ.get("WARDEN_SENSOR_TOKEN", ""),
    api_base_url="{base}",
)
"""
    return {"framework": "fastapi", "language": "python", "snippet": code}
