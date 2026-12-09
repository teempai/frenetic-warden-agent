/**
 * Frenetic Warden Shield — Zero-Dependency Node.js / Express / Next.js Edge Middleware v2
 *
 * Zero npm dependencies (Node 18+ built-in `fetch`, `node:dns/promises`, `node:net`, `node:url`).
 * - App security telemetry (401/403 auth bursts, 429 floods, 404 UUID enumeration) — zero PII/bodies sent
 * - Opt-in active IP/actor edge blocking + Surgical Virtual Patching v2 (shadow LOG & BLOCK modes)
 * - Supports all 8 linear-time primitives including post-DNS SSRF verification
 * - Local blast-radius circuit breaker + fail-open availability guarantee
 */

import dns from "node:dns/promises";
import net from "node:net";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LONG_ID_RE = /^[0-9]{4,}$/;
const TRAVERSAL_MARKERS = ["..", "%2e%2e", "%252e", "\\", "\u0000"];
const SSRF_DEFAULT_KEYS = [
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
];

function looksLikeIdResourcePath(pathname) {
  return String(pathname || "")
    .replace(/^\/+|\/+$/g, "")
    .split("/")
    .some((seg) => UUID_RE.test(seg) || LONG_ID_RE.test(seg));
}

function parseIsoEpochMs(raw) {
  if (!raw) return null;
  if (typeof raw === "number") return raw > 1e12 ? raw : raw * 1000;
  const ms = Date.parse(String(raw));
  return Number.isNaN(ms) ? null : ms;
}

function ipv4ToInt(ip) {
  const parts = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function ipInCidr(ip, cidr) {
  const cleanIp = String(ip || "").trim().replace(/^::ffff:/i, "");
  const [netAddr, prefixStr] = String(cidr || "").split("/");
  if (!netAddr) return false;
  if (net.isIPv4(cleanIp) && net.isIPv4(netAddr)) {
    const prefix = prefixStr === undefined ? 32 : Number.parseInt(prefixStr, 10);
    if (Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const a = ipv4ToInt(cleanIp);
    const b = ipv4ToInt(netAddr);
    return a !== null && b !== null && (a & mask) === (b & mask);
  }
  return cleanIp.toLowerCase() === netAddr.toLowerCase();
}

function isNonGlobalIp(ip, extraDenyCidrs = []) {
  const clean = String(ip || "").trim().replace(/^::ffff:/i, "").replace(/^\[|\]$/g, "");
  if (!clean) return false;
  if (clean === "::1" || clean === "::" || clean.toLowerCase().startsWith("fe80:") || clean.toLowerCase().startsWith("fc") || clean.toLowerCase().startsWith("fd")) {
    return true;
  }
  const privateCidrs = [
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "0.0.0.0/8",
    ...extraDenyCidrs,
  ];
  if (net.isIPv4(clean)) {
    return privateCidrs.some((c) => ipInCidr(clean, c));
  }
  return false;
}

async function isUrlSsrf(rawUrl, { extraDenyCidrs = [], resolveDns = true } = {}) {
  const cleaned = String(rawUrl || "").trim();
  if (!cleaned) return false;
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return /^[a-z][a-z0-9+.-]*:/i.test(cleaned) && !/^https?:/i.test(cleaned);
  }
  const scheme = parsed.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") return true;
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (
    host === "localhost" ||
    host === "localhost.localdomain" ||
    host === "metadata.google.internal" ||
    host === "metadata" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return true;
  }
  if (net.isIP(host)) {
    return isNonGlobalIp(host, extraDenyCidrs);
  }
  if (!resolveDns) return false;
  try {
    const records = await dns.lookup(host, { all: true });
    return records.some((r) => isNonGlobalIp(r.address, extraDenyCidrs));
  } catch {
    return false;
  }
}

function normalizePath(pathname) {
  const p = String(pathname || "/").trim() || "/";
  return p.length > 1 ? p.replace(/\/+$/, "") : p;
}

function routeMatches(pathname, { routeExact, routePrefix }) {
  const norm = normalizePath(pathname);
  if (routeExact) return norm === normalizePath(routeExact);
  if (routePrefix) {
    if (routePrefix === "/") return true;
    const pref = normalizePath(routePrefix);
    return norm === pref || norm.startsWith(`${pref}/`);
  }
  return false;
}

function safeDecode(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

export class WardenEdgeEnforcer {
  constructor({
    apiBaseUrl = "https://api.freneticsecurity.com",
    sensorToken = "",
    actuatorToken = "",
    enableEnforcement = false,
    pollIntervalMs = 10_000,
    telemetryIntervalMs = 10_000,
    exposeShadowHeader = false,
    resolveSsrfDns = true,
    fetchImpl = globalThis.fetch,
  } = {}) {
    this.apiBaseUrl = String(apiBaseUrl).replace(/\/+$/, "");
    this.sensorToken = String(sensorToken || "").trim();
    this.actuatorToken = String(actuatorToken || "").trim();
    this.enableEnforcement = Boolean(enableEnforcement && this.actuatorToken);
    this.pollIntervalMs = Math.max(250, Number(pollIntervalMs) || 10_000);
    this.telemetryIntervalMs = Math.max(250, Number(telemetryIntervalMs) || 10_000);
    this.exposeShadowHeader = Boolean(exposeShadowHeader);
    this.resolveSsrfDns = Boolean(resolveSsrfDns);
    this.fetchImpl = fetchImpl;

    this.blockedIps = new Map();
    this.blockedActors = new Map();
    this.virtualPatches = [];
    this.vpStats = new Map();
    this.vpTotals = new Map();
    this.locallyDegraded = new Set();
    this.lastSyncMs = 0;
    this.lastTelemetryMs = 0;
    this.syncInFlight = false;
    this.telemetryInFlight = false;
  }

  loadRulesPayload(data = {}) {
    const nextIps = new Map();
    for (const item of data.blocked_ips || []) {
      if (item && item.value) {
        nextIps.set(String(item.value).trim(), {
          orderId: String(item.order_id || ""),
          expiresMs: parseIsoEpochMs(item.expires_at),
        });
      }
    }
    const nextActors = new Map();
    for (const item of data.blocked_actors || []) {
      if (item && item.value) {
        nextActors.set(String(item.value).trim(), {
          orderId: String(item.order_id || ""),
          expiresMs: parseIsoEpochMs(item.expires_at),
        });
      }
    }
    const nextVps = [];
    const activeIds = new Set();
    for (const item of data.virtual_patches || []) {
      if (!item || !item.patch_id || !item.primitive) continue;
      let allowedRe = null;
      if (item.allowed_pattern) {
        try {
          allowedRe = new RegExp(item.allowed_pattern);
        } catch {
          continue;
        }
      }
      const pid = String(item.patch_id);
      activeIds.add(pid);
      nextVps.push({
        patchId: pid,
        mode: String(item.mode || "").toLowerCase() === "block" ? "block" : "shadow",
        primitive: String(item.primitive).toLowerCase(),
        routeExact: String(item.route_exact || ""),
        routePrefix: String(item.route_prefix || ""),
        methods: new Set((item.methods || []).map((m) => String(m).toUpperCase())),
        headerName: String(item.header_name || "").toLowerCase(),
        paramName: String(item.param_name || ""),
        matchValue: String(item.match_value || "").toLowerCase(),
        allowedRe,
        allowedCidrs: Array.isArray(item.allowed_cidrs) ? item.allowed_cidrs : [],
        denyCidrs: Array.isArray(item.deny_cidrs) ? item.deny_cidrs : [],
        literalTokens: (item.literal_tokens || []).map((t) => String(t).toLowerCase()),
        statusCode: Number(item.status_code) || 403,
        expiresMs: parseIsoEpochMs(item.expires_at),
        localBreakerRatio: Math.max(0.05, Math.min(1, Number(item.local_breaker_ratio) || 0.5)),
        localBreakerMinRequests: Math.max(5, Number(item.local_breaker_min_requests) || 20),
      });
    }
    this.blockedIps = nextIps;
    this.blockedActors = nextActors;
    this.virtualPatches = nextVps;
    for (const pid of [...this.locallyDegraded]) {
      if (!activeIds.has(pid)) this.locallyDegraded.delete(pid);
    }
    this.lastSyncMs = Date.now();
  }

  async refreshRules(force = false) {
    if (!this.enableEnforcement) return false;
    if (!force && (this.syncInFlight || Date.now() - this.lastSyncMs < this.pollIntervalMs)) {
      return false;
    }
    this.syncInFlight = true;
    try {
      const resp = await this.fetchImpl(`${this.apiBaseUrl}/v1/infra/actuator/edge-rules`, {
        method: "GET",
        headers: {
          "X-Warden-Actuator-Token": this.actuatorToken,
          Accept: "application/json",
        },
      });
      if (!resp.ok) return false;
      this.loadRulesPayload(await resp.json());
      return true;
    } catch {
      return false;
    } finally {
      this.syncInFlight = false;
    }
  }

  _statsBucket(patchId) {
    let b = this.vpStats.get(patchId);
    if (!b) {
      b = {
        patch_id: patchId,
        shadow_requests: 0,
        shadow_matched_benign: 0,
        block_requests: 0,
        block_matched: 0,
        block_5xx: 0,
        matched_paths: [],
        circuit_breaker_tripped: false,
      };
      this.vpStats.set(patchId, b);
    }
    return b;
  }

  recordStatus5xx(patchIds, statusCode) {
    if (statusCode < 500 || !patchIds?.length) return;
    for (const pid of patchIds) {
      this._statsBucket(pid).block_5xx += 1;
    }
  }

  async flushTelemetry(force = false) {
    if (!this.enableEnforcement || this.vpStats.size === 0) return false;
    if (!force && (this.telemetryInFlight || Date.now() - this.lastTelemetryMs < this.telemetryIntervalMs)) {
      return false;
    }
    this.telemetryInFlight = true;
    const patches = [...this.vpStats.values()];
    this.vpStats.clear();
    this.lastTelemetryMs = Date.now();
    try {
      const resp = await this.fetchImpl(`${this.apiBaseUrl}/v1/infra/actuator/edge-telemetry`, {
        method: "POST",
        headers: {
          "X-Warden-Actuator-Token": this.actuatorToken,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ patches }),
      });
      return resp.ok;
    } catch {
      return false;
    } finally {
      this.telemetryInFlight = false;
    }
  }

  async emitAppEvent({ category, sourceIp = "", actorId = "", resource = "", statusCode = 0 }) {
    if (!this.sensorToken || !category) return false;
    try {
      const resp = await this.fetchImpl(`${this.apiBaseUrl}/v1/infra/events`, {
        method: "POST",
        headers: {
          "X-Warden-Sensor-Token": this.sensorToken,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          events: [
            {
              event_type: "app_event",
              category,
              severity: "MEDIUM",
              actor_id: String(actorId || "").slice(0, 120),
              source_ip: String(sourceIp || "").slice(0, 64),
              resource: String(resource || "").slice(0, 240),
              status_code: Number(statusCode) || 0,
            },
          ],
        }),
      });
      return resp.ok;
    } catch {
      return false;
    }
  }

  async evaluateRequest({ method = "GET", pathname = "/", queryString = "", headers = {}, sourceIp = "", actorId = "", bodyObj = null }) {
    const now = Date.now();
    const cleanIp = String(sourceIp || "").trim();
    if (cleanIp && this.blockedIps.has(cleanIp)) {
      const entry = this.blockedIps.get(cleanIp);
      if (!entry.expiresMs || entry.expiresMs > now) {
        return { blocked: true, statusCode: 403, kind: "ip", orderId: entry.orderId, shadowHits: [], activeBlockIds: [] };
      }
      this.blockedIps.delete(cleanIp);
    }
    const cleanActor = String(actorId || "").trim();
    if (cleanActor && this.blockedActors.has(cleanActor)) {
      const entry = this.blockedActors.get(cleanActor);
      if (!entry.expiresMs || entry.expiresMs > now) {
        return { blocked: true, statusCode: 403, kind: "actor", orderId: entry.orderId, shadowHits: [], activeBlockIds: [] };
      }
      this.blockedActors.delete(cleanActor);
    }

    const meth = String(method || "GET").toUpperCase();
    const normHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) {
      normHeaders[String(k).toLowerCase()] = Array.isArray(v) ? v.join(",") : String(v ?? "");
    }
    const qsParams = new URLSearchParams(String(queryString || "").replace(/^\?/, ""));
    const shadowHits = [];
    const activeBlockIds = [];
    let blockDecision = null;

    for (const vp of this.virtualPatches) {
      if (vp.expiresMs && vp.expiresMs <= now) continue;
      const effMode = this.locallyDegraded.has(vp.patchId) ? "shadow" : vp.mode;
      const b = this._statsBucket(vp.patchId);
      if (effMode === "shadow") {
        b.shadow_requests += 1;
      } else {
        b.block_requests += 1;
        activeBlockIds.push(vp.patchId);
      }
      const tot = this.vpTotals.get(vp.patchId) || { blockReq: 0, blockHit: 0 };
      if (effMode === "block") tot.blockReq += 1;
      this.vpTotals.set(vp.patchId, tot);

      if (vp.methods.size > 0 && !vp.methods.has(meth)) continue;
      if (!routeMatches(pathname, vp)) continue;

      const matched = await this._matchPrimitive(vp, {
        pathname,
        queryString,
        qsParams,
        headers: normHeaders,
        sourceIp: cleanIp,
        bodyObj,
      });
      if (!matched) continue;

      if (b.matched_paths.length < 5 && !b.matched_paths.includes(pathname.slice(0, 120))) {
        b.matched_paths.push(pathname.slice(0, 120));
      }

      if (effMode === "shadow") {
        b.shadow_matched_benign += 1;
        shadowHits.push(vp.patchId);
      } else {
        b.block_matched += 1;
        tot.blockHit += 1;
        if (tot.blockReq >= vp.localBreakerMinRequests && tot.blockHit / tot.blockReq >= vp.localBreakerRatio) {
          this.locallyDegraded.add(vp.patchId);
          b.circuit_breaker_tripped = true;
          shadowHits.push(vp.patchId);
          continue;
        }
        if (!blockDecision) {
          blockDecision = {
            blocked: true,
            statusCode: vp.statusCode,
            kind: "virtual_patch",
            patchId: vp.patchId,
            primitive: vp.primitive,
          };
        }
      }
    }

    if (blockDecision) {
      return { ...blockDecision, shadowHits, activeBlockIds };
    }
    return { blocked: false, statusCode: 200, shadowHits, activeBlockIds };
  }

  async _matchPrimitive(vp, { pathname, queryString, qsParams, headers, sourceIp, bodyObj }) {
    const prim = vp.primitive;
    if (prim === "deny_header_present") {
      if (!(vp.headerName in headers)) return false;
      return vp.matchValue ? headers[vp.headerName].toLowerCase().includes(vp.matchValue) : true;
    }
    if (prim === "require_auth_header") {
      const val = (headers[vp.headerName || "authorization"] || "").trim();
      return !val;
    }
    if (prim === "deny_path_traversal") {
      const hay = `${pathname}?${queryString}`.toLowerCase();
      const dec = safeDecode(hay).toLowerCase();
      if (TRAVERSAL_MARKERS.some((m) => hay.includes(m) || dec.includes(m))) return true;
      if (vp.paramName) {
        for (const v of qsParams.getAll(vp.paramName)) {
          const low = v.toLowerCase();
          if (TRAVERSAL_MARKERS.some((m) => low.includes(m) || safeDecode(low).toLowerCase().includes(m))) {
            return true;
          }
        }
      }
      return false;
    }
    if (prim === "enforce_param_charset") {
      if (!vp.paramName || !vp.allowedRe) return false;
      const vals = [...qsParams.getAll(vp.paramName)];
      if (vals.length === 0 && bodyObj && typeof bodyObj === "object" && typeof bodyObj[vp.paramName] === "string") {
        vals.push(bodyObj[vp.paramName]);
      }
      if (vals.length === 0) return false;
      return vals.some((v) => !vp.allowedRe.test(String(v)));
    }
    if (prim === "deny_ssrf_post_dns") {
      const keys = vp.paramName ? [vp.paramName] : SSRF_DEFAULT_KEYS;
      const urls = [];
      for (const k of keys) {
        for (const v of qsParams.getAll(k)) {
          if (v.trim()) urls.push(v.trim());
        }
        if (bodyObj && typeof bodyObj === "object" && typeof bodyObj[k] === "string" && bodyObj[k].trim()) {
          urls.push(bodyObj[k].trim());
        }
      }
      for (const u of urls.slice(0, 8)) {
        if (await isUrlSsrf(u, { extraDenyCidrs: vp.denyCidrs, resolveDns: this.resolveSsrfDns })) {
          return true;
        }
      }
      return false;
    }
    if (prim === "restrict_route_cidr") {
      if (!vp.allowedCidrs.length) return false;
      return !vp.allowedCidrs.some((c) => ipInCidr(sourceIp, c));
    }
    if (prim === "deny_query_or_body_pattern") {
      if (!vp.literalTokens.length) return false;
      let hay = "";
      if (vp.paramName) {
        const vals = [...qsParams.getAll(vp.paramName)];
        if (bodyObj && typeof bodyObj === "object" && typeof bodyObj[vp.paramName] === "string") {
          vals.push(bodyObj[vp.paramName]);
        }
        hay = vals.join(" ").toLowerCase();
      } else {
        const bodyText = bodyObj ? JSON.stringify(bodyObj).slice(0, 65_536) : "";
        hay = `${pathname}?${queryString} ${safeDecode(queryString)} ${bodyText}`.toLowerCase();
      }
      return vp.literalTokens.some((tok) => hay.includes(tok));
    }
    if (prim === "surgical_route_disable") {
      return true;
    }
    return false;
  }
}

export function createWardenShieldMiddleware(options = {}) {
  const enforcer = new WardenEdgeEnforcer(options);
  const middleware = async (req, res, next) => {
    try {
      if (enforcer.enableEnforcement) {
        if (options.syncFlush) {
          await enforcer.refreshRules();
        } else {
          enforcer.refreshRules().catch(() => {});
        }
      }
      const parsed = new URL(req.originalUrl || req.url || "/", "http://warden.local");
      const xff = req.headers?.["x-forwarded-for"];
      const sourceIp = (Array.isArray(xff) ? xff[0] : String(xff || "")).split(",")[0].trim() || req.ip || req.socket?.remoteAddress || "";
      const actorId = typeof options.actorExtractor === "function" ? String(options.actorExtractor(req) || "") : "";
      const decision = await enforcer.evaluateRequest({
        method: req.method || "GET",
        pathname: parsed.pathname,
        queryString: parsed.search.replace(/^\?/, ""),
        headers: req.headers || {},
        sourceIp,
        actorId,
        bodyObj: req.body && typeof req.body === "object" ? req.body : null,
      });

      if (decision.blocked) {
        res.statusCode = decision.statusCode || 403;
        res.setHeader("Content-Type", "application/json");
        res.setHeader("X-Warden-Contained", "true");
        if (decision.patchId) {
          res.setHeader("X-Warden-Virtual-Patch", decision.patchId);
        }
        res.end(
          JSON.stringify({
            detail:
              decision.kind === "virtual_patch"
                ? "Blocked by Frenetic Warden surgical virtual patch."
                : "Blocked by Frenetic Warden active containment.",
            patch_id: decision.patchId || undefined,
            order_id: decision.orderId || undefined,
            primitive: decision.primitive || undefined,
          })
        );
        if (options.syncFlush) {
          await enforcer.flushTelemetry(true);
        } else {
          enforcer.flushTelemetry().catch(() => {});
        }
        return;
      }

      if (enforcer.exposeShadowHeader && decision.shadowHits.length > 0) {
        res.setHeader("X-Warden-VP-Shadow", decision.shadowHits.slice(0, 4).join(","));
      }

      res.on("finish", () => {
        const s = res.statusCode || 200;
        enforcer.recordStatus5xx(decision.activeBlockIds, s);
        enforcer.flushTelemetry().catch(() => {});
        let category = "";
        if (s === 401 || s === 403) category = "auth_failure";
        else if (s === 429) category = "rate_limit_burst";
        else if (s === 404 && looksLikeIdResourcePath(parsed.pathname)) category = "resource_enum_404";
        if (category) {
          enforcer.emitAppEvent({ category, sourceIp, actorId, resource: parsed.pathname, statusCode: s }).catch(() => {});
        }
      });
    } catch {
      // Fail open: never break customer application traffic
    }
    next();
  };
  middleware.enforcer = enforcer;
  return middleware;
}

export function createNextjsWardenGuard(options = {}) {
  const enforcer = new WardenEdgeEnforcer(options);
  const guard = (handler) => async (req, context) => {
    try {
      if (enforcer.enableEnforcement) {
        if (options.syncFlush) {
          await enforcer.refreshRules();
        } else {
          enforcer.refreshRules().catch(() => {});
        }
      }
      const parsed = new URL(req.url);
      const headersObj = {};
      req.headers?.forEach?.((v, k) => {
        headersObj[k.toLowerCase()] = v;
      });
      const sourceIp = (headersObj["x-forwarded-for"] || "").split(",")[0].trim();
      let bodyObj = null;
      if (["POST", "PUT", "PATCH"].includes((req.method || "GET").toUpperCase()) && (headersObj["content-type"] || "").includes("json")) {
        try {
          bodyObj = await req.clone().json();
        } catch {
          bodyObj = null;
        }
      }
      const decision = await enforcer.evaluateRequest({
        method: req.method || "GET",
        pathname: parsed.pathname,
        queryString: parsed.search.replace(/^\?/, ""),
        headers: headersObj,
        sourceIp,
        bodyObj,
      });
      if (decision.blocked) {
        if (options.syncFlush) await enforcer.flushTelemetry(true);
        else enforcer.flushTelemetry().catch(() => {});
        return new Response(
          JSON.stringify({
            detail: "Blocked by Frenetic Warden surgical virtual patch.",
            patch_id: decision.patchId || undefined,
            primitive: decision.primitive || undefined,
          }),
          {
            status: decision.statusCode || 403,
            headers: {
              "Content-Type": "application/json",
              "X-Warden-Contained": "true",
              ...(decision.patchId ? { "X-Warden-Virtual-Patch": decision.patchId } : {}),
            },
          }
        );
      }
      const resp = await handler(req, context);
      if (resp) {
        enforcer.recordStatus5xx(decision.activeBlockIds, resp.status || 200);
        if (options.syncFlush) await enforcer.flushTelemetry(true);
        else enforcer.flushTelemetry().catch(() => {});
      }
      return resp;
    } catch {
      return handler(req, context);
    }
  };
  guard.enforcer = enforcer;
  return guard;
}
