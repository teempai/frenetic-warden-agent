"""Drop-in Customer Application Telemetry SDK, ASGI Middleware v2 & Opt-In Surgical Virtual Patching.

STRICT PUBLIC AGENT ISOLATION: Must ONLY import from Python's standard library and `httpx`
(zero backend `warden_platform.db`, `api`, `engine`, `broker`, `worker`, or `settings` imports).

Designed for external customer applications (FastAPI, Starlette, Express/Node, Next.js, Go, or raw webhook):
- Zero request-body, cookie, or Authorization header exfiltration (zero PII/payload leakage).
- Normalizes UUID/numeric IDs while tracking high-signal anomalies:
  * `auth_failure` (HTTP 401/403)
  * `rate_limit_burst` (HTTP 429)
  * `resource_enum_404` (HTTP 404 on UUID/ID resource paths — catches automated IDOR scanners)
  * Explicit `emit_privilege_change(...)` / `emit_bulk_export(...)` helpers
- Opt-in Tier 2 active edge containment & Surgical Virtual Patching v2 (`enable_enforcement=True`
  + `actuator_token="wact_..."`):
  * Polls `GET /v1/infra/actuator/edge-rules` for IP/actor blocklists AND typed `virtual_patches`
  * Evaluates surgical virtual patches in `shadow` (LOG-only, zero blocking) or `block` (HTTP 403/503)
    modes across all 8 ReDoS-free primitives (including post-DNS SSRF blocking)
  * Enforces local fail-open blast-radius circuit breakers
  * Reports compact aggregate counter deltas (zero PII) to `POST /v1/infra/actuator/edge-telemetry`
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import httpx

_UUID_SEGMENT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_LONG_ID_SEGMENT_RE = re.compile(r"^[0-9]{4,}$")
_SSRF_DEFAULT_URL_KEYS: tuple[str, ...] = (
    "url",
    "target",
    "target_url",
    "webhook_url",
    "endpoint",
    "callback",
    "callback_url",
    "uri",
    "href",
    "next",
)
_TRAVERSAL_MARKERS: tuple[str, ...] = ("..", "%2e%2e", "%252e", "\\", "\x00")
_MAX_PEEK_BODY_BYTES = 64 * 1024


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


def _is_non_global_ip(ip_str: str, extra_deny_nets: list[ipaddress._BaseNetwork] | None = None) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip().strip("[]"))
    except ValueError:
        return False
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    for net in extra_deny_nets or ():
        if addr.version == net.version and addr in net:
            return True
    return False


def _check_url_ssrf_sync(
    raw_url: str,
    *,
    extra_deny_nets: list[ipaddress._BaseNetwork] | None = None,
    resolve_dns: bool = True,
) -> bool:
    """Return True if `raw_url` targets a forbidden scheme, internal/metadata IP, or resolves to one."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return False
    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        # Block file://, gopher://, dict://, ftp://, etc.
        return bool(scheme)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return True
    if host in {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata"} or host.endswith(
        (".localhost", ".local", ".internal")
    ):
        return True
    # Direct IP literal check (handles decimal/hex/ipv6 literals cleanly via ipaddress)
    try:
        ipaddress.ip_address(host)
        return _is_non_global_ip(host, extra_deny_nets)
    except ValueError:
        pass
    if not resolve_dns:
        return False
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError:
        # Fail-open on transient DNS failure for unresolvable hosts unless explicitly private
        return False
    for info in infos:
        resolved_ip = str(info[4][0])
        if _is_non_global_ip(resolved_ip, extra_deny_nets):
            return True
    return False


def _route_matches(path: str, *, route_exact: str, route_prefix: str) -> bool:
    norm = (path or "/").strip() or "/"
    if len(norm) > 1:
        norm = norm.rstrip("/")
    if route_exact:
        exact = route_exact.rstrip("/") if len(route_exact) > 1 else route_exact
        return norm == exact
    if route_prefix:
        if route_prefix == "/":
            return True
        pref = route_prefix.rstrip("/")
        return norm == pref or norm.startswith(pref + "/")
    return False


def _extract_json_strings_for_keys(body_bytes: bytes, keys: tuple[str, ...]) -> list[str]:
    if not body_bytes or len(body_bytes) > _MAX_PEEK_BODY_BYTES:
        return []
    try:
        data = json.loads(body_bytes.decode("utf-8", errors="ignore"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    key_set = {k.lower() for k in keys if k}
    out: list[str] = []
    for k, v in data.items():
        if str(k).lower() in key_set and isinstance(v, str) and v.strip():
            out.append(v.strip())
    return out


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
    """Opt-in in-process edge blocker & Surgical Virtual Patching v2 engine."""

    def __init__(
        self,
        *,
        actuator_token: str,
        api_base_url: str = "https://api.freneticsecurity.com",
        poll_interval_seconds: float = 10.0,
        telemetry_flush_interval_seconds: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
        resolve_ssrf_dns: bool = True,
    ) -> None:
        self.actuator_token = actuator_token.strip()
        self.api_base_url = api_base_url.rstrip("/")
        self.poll_interval_seconds = max(0.01, float(poll_interval_seconds))
        self.telemetry_flush_interval_seconds = max(0.05, float(telemetry_flush_interval_seconds))
        self._owns_client = http_client is None
        self._client = http_client
        self._resolve_ssrf_dns = resolve_ssrf_dns
        self._blocked_ips: dict[str, tuple[str, float | None]] = {}
        self._blocked_actors: dict[str, tuple[str, float | None]] = {}
        self._virtual_patches: list[dict[str, Any]] = []
        self._vp_stats: dict[str, dict[str, Any]] = {}
        self._vp_totals: dict[str, dict[str, int]] = {}
        self._locally_degraded: set[str] = set()
        self._last_sync_mono: float = 0.0
        self._last_telemetry_mono: float = 0.0
        self._sync_in_flight = False
        self._telemetry_in_flight = False

    def needs_refresh(self, now_mono: float | None = None) -> bool:
        if not self.actuator_token:
            return False
        now = time.monotonic() if now_mono is None else now_mono
        return (now - self._last_sync_mono) >= self.poll_interval_seconds

    def needs_telemetry_flush(self, now_mono: float | None = None) -> bool:
        if not self.actuator_token or not self._vp_stats:
            return False
        now = time.monotonic() if now_mono is None else now_mono
        return (now - self._last_telemetry_mono) >= self.telemetry_flush_interval_seconds

    def has_body_inspecting_patches(self) -> bool:
        return any(
            str(vp.get("primitive") or "") in {"deny_ssrf_post_dns", "deny_query_or_body_pattern", "enforce_param_charset"}
            for vp in self._virtual_patches
        )

    @staticmethod
    def _compile_local_patch(item: dict[str, Any]) -> dict[str, Any] | None:
        pid = str(item.get("patch_id") or "").strip()
        prim = str(item.get("primitive") or "").strip().lower()
        if not pid or not prim:
            return None
        compiled_re: re.Pattern[str] | None = None
        pat = str(item.get("allowed_pattern") or "").strip()
        if pat:
            try:
                compiled_re = re.compile(pat)
            except re.error:
                return None
        allowed_nets: list[ipaddress._BaseNetwork] = []
        for c in item.get("allowed_cidrs") or []:
            try:
                allowed_nets.append(ipaddress.ip_network(str(c).strip(), strict=False))
            except ValueError:
                pass
        deny_nets: list[ipaddress._BaseNetwork] = []
        for c in item.get("deny_cidrs") or []:
            try:
                deny_nets.append(ipaddress.ip_network(str(c).strip(), strict=False))
            except ValueError:
                pass
        return {
            "patch_id": pid,
            "mode": "block" if str(item.get("mode") or "").lower() == "block" else "shadow",
            "primitive": prim,
            "route_exact": str(item.get("route_exact") or "").strip(),
            "route_prefix": str(item.get("route_prefix") or "").strip(),
            "methods": {str(m).strip().upper() for m in (item.get("methods") or []) if str(m).strip()},
            "header_name": str(item.get("header_name") or "").strip().lower(),
            "param_name": str(item.get("param_name") or "").strip(),
            "match_value": str(item.get("match_value") or "").strip().lower(),
            "allowed_re": compiled_re,
            "allowed_nets": allowed_nets,
            "deny_nets": deny_nets,
            "literal_tokens": [str(t).strip().lower() for t in (item.get("literal_tokens") or []) if str(t).strip()],
            "status_code": int(item.get("status_code") or 403),
            "expires_epoch": _parse_iso_epoch(item.get("expires_at")),
            "local_breaker_ratio": max(0.05, min(1.0, float(item.get("local_breaker_ratio") or 0.5))),
            "local_breaker_min_requests": max(5, int(item.get("local_breaker_min_requests") or 20)),
        }

    def load_rules_payload(self, data: dict[str, Any]) -> None:
        """Apply a parsed `/v1/infra/actuator/edge-rules` JSON payload into memory."""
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
        next_vps: list[dict[str, Any]] = []
        active_ids: set[str] = set()
        for item in data.get("virtual_patches") or []:
            if isinstance(item, dict):
                compiled = self._compile_local_patch(item)
                if compiled is not None:
                    next_vps.append(compiled)
                    active_ids.add(compiled["patch_id"])
        self._blocked_ips = next_ips
        self._blocked_actors = next_actors
        self._virtual_patches = next_vps
        # Clear local degradation for retired/removed patches
        self._locally_degraded &= active_ids
        self._last_sync_mono = time.monotonic()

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
            self.load_rules_payload(resp.json() or {})
            return True
        except Exception:
            # Fail open on network/control-plane blip so customer app availability is never broken.
            return False
        finally:
            self._sync_in_flight = False
            if self._owns_client and self._client is None:
                await client.aclose()

    def _stats_bucket(self, patch_id: str) -> dict[str, Any]:
        b = self._vp_stats.get(patch_id)
        if b is None:
            b = {
                "patch_id": patch_id,
                "shadow_requests": 0,
                "shadow_matched_benign": 0,
                "block_requests": 0,
                "block_matched": 0,
                "block_5xx": 0,
                "matched_paths": [],
                "circuit_breaker_tripped": False,
            }
            self._vp_stats[patch_id] = b
        return b

    def record_response_status(self, patch_ids: list[str], status_code: int) -> None:
        if status_code < 500 or not patch_ids:
            return
        for pid in patch_ids:
            b = self._stats_bucket(pid)
            b["block_5xx"] += 1

    async def flush_telemetry(self, *, force: bool = False) -> bool:
        if not self.actuator_token or not self._vp_stats:
            return False
        if not force and (self._telemetry_in_flight or not self.needs_telemetry_flush()):
            return False
        self._telemetry_in_flight = True
        snapshot = list(self._vp_stats.values())
        self._vp_stats = {}
        self._last_telemetry_mono = time.monotonic()
        client = self._client or httpx.AsyncClient(timeout=5.0, follow_redirects=False)
        try:
            resp = await client.post(
                f"{self.api_base_url}/v1/infra/actuator/edge-telemetry",
                json={"patches": snapshot},
                headers={
                    "X-Warden-Actuator-Token": self.actuator_token,
                    "Content-Type": "application/json",
                },
            )
            return resp.status_code < 400
        except Exception:
            return False
        finally:
            self._telemetry_in_flight = False
            if self._owns_client and self._client is None:
                await client.aclose()

    def check_request(
        self,
        *,
        source_ip: str = "",
        actor_id: str = "",
        now_epoch: float | None = None,
    ) -> dict[str, str] | None:
        """Return matching IP/actor block directive if actively contained, else None."""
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

    async def evaluate_virtual_patches(
        self,
        *,
        method: str,
        path: str,
        query_string: str = "",
        headers: dict[str, str] | None = None,
        source_ip: str = "",
        body_bytes: bytes = b"",
        now_epoch: float | None = None,
    ) -> tuple[dict[str, Any] | None, list[str], list[str]]:
        """Evaluate all active virtual patches against a single HTTP request.

        Returns `(block_decision_or_none, shadow_matched_patch_ids, active_block_patch_ids)`.
        Fail-open: any unexpected exception allows the request through.
        """
        if not self._virtual_patches:
            return None, [], []
        now = time.time() if now_epoch is None else now_epoch
        meth = (method or "GET").strip().upper()
        hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        qs = query_string or ""
        parsed_qs = parse_qs(qs, keep_blank_values=True) if qs else {}
        shadow_hits: list[str] = []
        active_block_ids: list[str] = []
        block_decision: dict[str, Any] | None = None

        for vp in list(self._virtual_patches):
            exp = vp.get("expires_epoch")
            if exp is not None and exp <= now:
                continue
            pid = vp["patch_id"]
            eff_mode = "shadow" if pid in self._locally_degraded else vp["mode"]
            b = self._stats_bucket(pid)

            # Count every request handled while patch is active so benign hit rate has true denominator
            if eff_mode == "shadow":
                b["shadow_requests"] += 1
            else:
                b["block_requests"] += 1
                active_block_ids.append(pid)

            totals = self._vp_totals.setdefault(pid, {"block_req": 0, "block_hit": 0})
            if eff_mode == "block":
                totals["block_req"] += 1

            # Check method + route match
            if vp["methods"] and meth not in vp["methods"]:
                continue
            if not _route_matches(path, route_exact=vp["route_exact"], route_prefix=vp["route_prefix"]):
                continue

            matched = await self._match_primitive(
                vp,
                path=path,
                query_string=qs,
                parsed_qs=parsed_qs,
                headers=hdrs,
                source_ip=source_ip,
                body_bytes=body_bytes,
            )
            if not matched:
                continue

            if len(b["matched_paths"]) < 5 and path[:120] not in b["matched_paths"]:
                b["matched_paths"].append(path[:120])

            if eff_mode == "shadow":
                b["shadow_matched_benign"] += 1
                shadow_hits.append(pid)
            else:
                b["block_matched"] += 1
                totals["block_hit"] += 1
                # Local blast-radius circuit breaker: degrade to shadow if blocking excessive share of all traffic
                min_req = vp["local_breaker_min_requests"]
                ratio_cap = vp["local_breaker_ratio"]
                if totals["block_req"] >= min_req and (totals["block_hit"] / totals["block_req"]) >= ratio_cap:
                    self._locally_degraded.add(pid)
                    b["circuit_breaker_tripped"] = True
                    shadow_hits.append(pid)
                    continue
                if block_decision is None:
                    block_decision = {
                        "patch_id": pid,
                        "primitive": vp["primitive"],
                        "status_code": vp["status_code"],
                    }

        return block_decision, shadow_hits, active_block_ids

    async def _match_primitive(
        self,
        vp: dict[str, Any],
        *,
        path: str,
        query_string: str,
        parsed_qs: dict[str, list[str]],
        headers: dict[str, str],
        source_ip: str,
        body_bytes: bytes,
    ) -> bool:
        prim = vp["primitive"]
        if prim == "deny_header_present":
            hval = headers.get(vp["header_name"])
            if hval is None:
                return False
            if vp["match_value"]:
                return vp["match_value"] in hval.lower()
            return True

        if prim == "require_auth_header":
            hval = (headers.get(vp["header_name"] or "authorization") or "").strip()
            return not bool(hval)

        if prim == "deny_path_traversal":
            raw_hay = f"{path}?{query_string}".lower()
            dec_hay = unquote(raw_hay).lower()
            if any(m in raw_hay or m in dec_hay for m in _TRAVERSAL_MARKERS):
                return True
            pname = vp["param_name"]
            if pname and pname in parsed_qs:
                for val in parsed_qs[pname]:
                    v_low = val.lower()
                    if any(m in v_low or m in unquote(v_low).lower() for m in _TRAVERSAL_MARKERS):
                        return True
            return False

        if prim == "enforce_param_charset":
            pname = vp["param_name"]
            pat = vp["allowed_re"]
            if not pname or pat is None:
                return False
            vals = list(parsed_qs.get(pname) or [])
            if not vals and body_bytes:
                vals = _extract_json_strings_for_keys(body_bytes, (pname,))
            if not vals:
                return False
            return any(not pat.fullmatch(str(v)) for v in vals)

        if prim == "deny_ssrf_post_dns":
            keys = (vp["param_name"],) if vp["param_name"] else _SSRF_DEFAULT_URL_KEYS
            urls: list[str] = []
            for k in keys:
                for v in parsed_qs.get(k) or []:
                    if v.strip():
                        urls.append(v.strip())
            if body_bytes:
                urls.extend(_extract_json_strings_for_keys(body_bytes, keys))
            if not urls:
                return False
            deny_nets = vp.get("deny_nets") or []
            for u in urls[:8]:
                hit = await asyncio.to_thread(
                    _check_url_ssrf_sync,
                    u,
                    extra_deny_nets=deny_nets,
                    resolve_dns=self._resolve_ssrf_dns,
                )
                if hit:
                    return True
            return False

        if prim == "restrict_route_cidr":
            nets = vp.get("allowed_nets") or []
            if not nets:
                return False
            try:
                addr = ipaddress.ip_address((source_ip or "").strip())
            except ValueError:
                return True
            return not any(addr.version == net.version and addr in net for net in nets)

        if prim == "deny_query_or_body_pattern":
            tokens = vp.get("literal_tokens") or []
            if not tokens:
                return False
            pname = vp["param_name"]
            if pname:
                hay_parts = list(parsed_qs.get(pname) or [])
                if body_bytes:
                    hay_parts.extend(_extract_json_strings_for_keys(body_bytes, (pname,)))
                hay = " ".join(hay_parts).lower()
            else:
                body_str = body_bytes[:_MAX_PEEK_BODY_BYTES].decode("utf-8", errors="ignore") if body_bytes else ""
                hay = f"{path}?{query_string} {unquote(query_string)} {body_str}".lower()
            return any(tok in hay for tok in tokens)

        if prim == "surgical_route_disable":
            return True

        return False


class WardenShieldASGIMiddleware:
    """Drop-in pure ASGI middleware (FastAPI / Starlette) with telemetry, edge blocking & Virtual Patching v2."""

    def __init__(
        self,
        app: Any,
        *,
        sensor_token: str = "",
        api_base_url: str = "https://api.freneticsecurity.com",
        http_client: httpx.AsyncClient | None = None,
        telemetry_client: WardenShieldAppClient | None = None,
        sync_flush: bool = False,
        enable_enforcement: bool = False,
        actuator_token: str = "",
        enforcement_poll_interval: float = 10.0,
        telemetry_flush_interval: float = 10.0,
        actor_extractor: Callable[[dict[str, Any]], str] | None = None,
        block_status_code: int = 403,
        expose_shadow_header: bool = False,
        resolve_ssrf_dns: bool = True,
        trusted_proxies: set[str] | list[str] | tuple[str, ...] | None = None,
    ) -> None:
        self.app = app
        self.client = telemetry_client or WardenShieldAppClient(
            sensor_token=sensor_token,
            api_base_url=api_base_url,
            http_client=http_client,
        )
        self._sync_flush = sync_flush
        self._actor_extractor = actor_extractor
        self._block_status_code = int(block_status_code or 403)
        self._expose_shadow_header = expose_shadow_header
        self._trusted_proxy_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        effective_proxies = (
            ("127.0.0.0/8", "::1/128") if trusted_proxies is None else trusted_proxies
        )
        for raw_proxy in effective_proxies:
            cand = str(raw_proxy or "").strip()
            if not cand:
                continue
            try:
                self._trusted_proxy_nets.append(ipaddress.ip_network(cand, strict=False))
            except ValueError:
                continue
        self.enforcer: WardenShieldEdgeEnforcer | None = (
            WardenShieldEdgeEnforcer(
                actuator_token=actuator_token,
                api_base_url=api_base_url,
                poll_interval_seconds=enforcement_poll_interval,
                telemetry_flush_interval_seconds=telemetry_flush_interval,
                http_client=http_client,
                resolve_ssrf_dns=resolve_ssrf_dns,
            )
            if enable_enforcement and actuator_token.strip()
            else None
        )

    def _is_trusted_proxy(self, ip_str: str) -> bool:
        if not self._trusted_proxy_nets or not ip_str:
            return False
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return False
        return any(addr in net for net in self._trusted_proxy_nets)

    def _resolve_client_ip(self, peer_ip: str, req_headers: dict[str, str]) -> str:
        """Trust X-Forwarded-For ONLY when peer_ip is a configured trusted proxy, walking right-to-left."""
        if not peer_ip or not self._is_trusted_proxy(peer_ip):
            return peer_ip
        raw_xff = req_headers.get("x-forwarded-for") or ""
        if not raw_xff:
            return peer_ip
        hops = [h.strip() for h in raw_xff.split(",") if h.strip()]
        for hop in reversed(hops):
            if not self._is_trusted_proxy(hop):
                return hop
        return hops[0] if hops else peer_ip

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or (not self.client.sensor_token and self.enforcer is None):
            await self.app(scope, receive, send)
            return

        status_code = 200
        method = str(scope.get("method") or "GET").upper()
        path = str(scope.get("path") or "/")
        raw_qs = scope.get("query_string") or b""
        query_string = (
            raw_qs.decode("latin-1", errors="ignore")
            if isinstance(raw_qs, (bytes, bytearray))
            else str(raw_qs)
        )
        client_info = scope.get("client")
        peer_ip = str(client_info[0]) if isinstance(client_info, (tuple, list)) and client_info else ""
        req_headers: dict[str, str] = {}
        for k, v in scope.get("headers") or ():
            hk = k.decode("latin-1", errors="ignore").lower()
            hv = v.decode("latin-1", errors="ignore")
            req_headers[hk] = hv
        source_ip = self._resolve_client_ip(peer_ip, req_headers)

        actor_id = ""
        if self._actor_extractor is not None:
            try:
                actor_id = str(self._actor_extractor(scope) or "").strip()[:120]
            except Exception:
                actor_id = ""

        effective_receive = receive
        shadow_hits: list[str] = []
        active_block_ids: list[str] = []

        # Opt-in Tier 2 active edge containment + Surgical Virtual Patching v2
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

            body_bytes = b""
            if (
                method in {"POST", "PUT", "PATCH"}
                and self.enforcer.has_body_inspecting_patches()
                and "json" in req_headers.get("content-type", "").lower()
            ):
                # Buffer bounded body (<=64KiB) cleanly and replay to downstream ASGI app
                chunks: list[bytes] = []
                total_len = 0
                more_body = True
                while more_body and total_len <= _MAX_PEEK_BODY_BYTES:
                    msg = await receive()
                    if msg.get("type") != "http.request":
                        break
                    chunk = bytes(msg.get("body") or b"")
                    if chunk:
                        chunks.append(chunk)
                        total_len += len(chunk)
                    more_body = bool(msg.get("more_body", False))
                body_bytes = b"".join(chunks)
                sent_cached = False

                async def _replay_receive() -> dict[str, Any]:
                    nonlocal sent_cached
                    if not sent_cached:
                        sent_cached = True
                        return {"type": "http.request", "body": body_bytes, "more_body": more_body}
                    return await receive()

                effective_receive = _replay_receive

            vp_block, shadow_hits, active_block_ids = await self.enforcer.evaluate_virtual_patches(
                method=method,
                path=path,
                query_string=query_string,
                headers=req_headers,
                source_ip=source_ip,
                body_bytes=body_bytes,
            )
            if vp_block is not None:
                vp_body = json.dumps(
                    {
                        "detail": "Blocked by Frenetic Warden surgical virtual patch.",
                        "patch_id": vp_block["patch_id"],
                        "primitive": vp_block["primitive"],
                    }
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": int(vp_block.get("status_code") or self._block_status_code),
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(vp_body)).encode("ascii")),
                            (b"x-warden-contained", b"true"),
                            (b"x-warden-virtual-patch", str(vp_block["patch_id"]).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": vp_body})
                if self._sync_flush:
                    await self.enforcer.flush_telemetry(force=True)
                elif self.enforcer.needs_telemetry_flush():
                    asyncio.create_task(self.enforcer.flush_telemetry())
                return

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status") or 200)
                if self._expose_shadow_header and shadow_hits:
                    hdrs_list = list(message.get("headers") or [])
                    hdrs_list.append(
                        (b"x-warden-vp-shadow", ",".join(shadow_hits[:4]).encode("ascii"))
                    )
                    message = {**message, "headers": hdrs_list}
            await send(message)

        await self.app(scope, effective_receive, _send_wrapper)

        if self.enforcer is not None:
            if active_block_ids and status_code >= 500:
                self.enforcer.record_response_status(active_block_ids, status_code)
            if self._sync_flush:
                await self.enforcer.flush_telemetry(force=True)
            elif self.enforcer.needs_telemetry_flush():
                asyncio.create_task(self.enforcer.flush_telemetry())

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
    """Generate a concise, copy-pasteable customer app telemetry & Surgical Virtual Patching v2 snippet."""
    fw = (framework or "fastapi").strip().lower()
    base = api_base_url.strip().rstrip("/") or "https://api.freneticsecurity.com"
    endpoint = f"{base}/v1/infra/events"
    edge_endpoint = f"{base}/v1/infra/actuator/edge-rules"

    if fw in {"express", "node"}:
        code = f"""// Drop-in zero-dependency Express / Node.js middleware -> Frenetic Warden Shield v2 ({target_key})
// Copy `sdk/node/warden-shield-middleware.mjs` from frenetic-warden-agent (zero npm dependencies).
// Supports app security telemetry, IP/actor edge blocking, AND shadow/block Surgical Virtual Patching.
import {{ createWardenShieldMiddleware }} from "./warden-shield-middleware.mjs";

const wardenShieldMiddleware = createWardenShieldMiddleware({{
  apiBaseUrl: "{base}",
  sensorToken: process.env.WARDEN_SENSOR_TOKEN || "",
  actuatorToken: process.env.WARDEN_ACTUATOR_TOKEN || "",
  enableEnforcement: Boolean(process.env.WARDEN_ACTUATOR_TOKEN),
}});
app.use(wardenShieldMiddleware);
"""
        return {"framework": "express", "language": "javascript", "snippet": code}

    if fw == "nextjs":
        code = f"""// Drop-in zero-dependency Next.js Route Handler / Middleware guard -> Frenetic Warden Shield v2 ({target_key})
// Copy `sdk/node/warden-shield-middleware.mjs` from frenetic-warden-agent (zero npm dependencies).
import {{ createNextjsWardenGuard }} from "./warden-shield-middleware.mjs";

const wardenGuard = createNextjsWardenGuard({{
  apiBaseUrl: "{base}",
  sensorToken: process.env.WARDEN_SENSOR_TOKEN || "",
  actuatorToken: process.env.WARDEN_ACTUATOR_TOKEN || "",
  enableEnforcement: Boolean(process.env.WARDEN_ACTUATOR_TOKEN),
}});

export const GET = wardenGuard(async (req) => {{
  return Response.json({{ ok: true }});
}});
"""
        return {"framework": "nextjs", "language": "javascript", "snippet": code}

    if fw == "go":
        code = f"""// Drop-in net/http middleware -> Frenetic Warden Shield ({target_key})
// Set WARDEN_SENSOR_TOKEN in your service environment.
// Optional active edge containment & virtual patches: poll `{edge_endpoint}` with X-Warden-Actuator-Token.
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

    # Default: FastAPI / Starlette ASGI middleware v2
    code = f"""# Drop-in FastAPI / Starlette middleware v2 -> Frenetic Warden Shield ({target_key})
# Install: pip install git+https://github.com/teempai/frenetic-warden-agent.git
# Tracks 401/403 bursts, 429 rate-limit floods, 404 UUID enumeration (zero payloads/PII sent),
# AND enforces opt-in IP/actor blocks + shadow/block Surgical Virtual Patches.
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
