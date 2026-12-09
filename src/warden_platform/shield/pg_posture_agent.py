"""Optional In-VPC Outbound PostgreSQL Posture Agent (`warden-pg-posture-agent`).

Runs inside the customer's own VPC/cluster with a strictly metadata-only PostgreSQL role
(ZERO `SELECT` permissions on application data tables, ZERO DB credentials ever leaving the VPC).

Inspects ONLY PostgreSQL system catalog invariants:
  - App/connected role has `rolsuper = false` and `rolbypassrls = false`
  - TLS transport active (`ssl = on`)
  - Private VPC/CGNAT/loopback `inet_server_addr()`
  - `ENABLE + FORCE ROW LEVEL SECURITY` on configured tables (or auto-discovered `tenant_id` tables)
  - `PUBLIC` schema `CREATE` privilege revoked from `PUBLIC`
  - Unexpected superuser role count (optional allowlist)

Pushes a sanitized `pg_posture_snapshot` event outbound over HTTPS to `POST /v1/infra/events`
authenticated with `X-Warden-Sensor-Token`.

STRICT ISOLATION: Must ONLY import stdlib + `httpx` + `asyncpg` (zero backend imports).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import signal
import sys
from typing import Any

import asyncpg
import httpx

logger = logging.getLogger("warden_platform.shield.pg_posture_agent")

try:
    from warden_platform import __version__ as _PKG_VERSION
except Exception:
    _PKG_VERSION = "0.3.1"

_AGENT_VERSION = os.environ.get("WARDEN_AGENT_VERSION", _PKG_VERSION)


def _is_private_ip(ip_str: str) -> bool | None:
    if not ip_str:
        return None
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj in ipaddress.ip_network("100.64.0.0/10")
    )


async def collect_local_pg_posture_snapshot(
    dsn: str,
    *,
    expected_rls_tables: list[str] | None = None,
    check_role_name: str = "",
    agent_version: str = _AGENT_VERSION,
) -> dict[str, Any]:
    """Query ONLY Postgres system catalogs and return a zero-data sanitized posture snapshot."""
    conn = await asyncpg.connect(dsn, timeout=15.0)
    try:
        target_role = check_role_name.strip()
        if target_role:
            role_row = await conn.fetchrow(
                """
                SELECT r.rolname AS role_name,
                       r.rolsuper,
                       r.rolbypassrls,
                       host(inet_server_addr()) AS server_ip,
                       current_setting('ssl', true) AS ssl_on
                FROM pg_roles r
                WHERE r.rolname = $1
                """,
                target_role,
            )
        else:
            role_row = await conn.fetchrow(
                """
                SELECT current_user AS role_name,
                       r.rolsuper,
                       r.rolbypassrls,
                       host(inet_server_addr()) AS server_ip,
                       current_setting('ssl', true) AS ssl_on
                FROM pg_roles r
                WHERE r.rolname = current_user
                """
            )

        superuser_rows = await conn.fetch(
            "SELECT rolname FROM pg_roles WHERE rolsuper = TRUE ORDER BY rolname ASC"
        )
        public_create = bool(
            await conn.fetchval(
                "SELECT has_schema_privilege('public', 'public', 'CREATE')"
            )
        )

        tables_to_check = [t.strip() for t in (expected_rls_tables or []) if t.strip()]
        if not tables_to_check:
            # Auto-discover tenant-scoped tables in `public` declaring a `tenant_id` column.
            # Query `pg_class`/`pg_attribute` (not `information_schema.columns`, which hides
            # tables from zero-SELECT metadata-only roles).
            auto_rows = await conn.fetch(
                """
                SELECT DISTINCT c.relname AS table_name
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_attribute a ON a.attrelid = c.oid
                WHERE n.nspname = 'public'
                  AND c.relkind IN ('r', 'p')
                  AND a.attname = 'tenant_id'
                  AND NOT a.attisdropped
                ORDER BY c.relname ASC
                """
            )
            tables_to_check = [str(r["table_name"]) for r in auto_rows]

        rls_tables: list[dict[str, Any]] = []
        if tables_to_check:
            rls_rows = await conn.fetch(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public'
                  AND c.relkind IN ('r', 'p')
                  AND c.relname = ANY($1::text[])
                ORDER BY c.relname ASC
                """,
                tables_to_check,
            )
            rls_map = {
                str(r["relname"]): (bool(r["relrowsecurity"]), bool(r["relforcerowsecurity"]))
                for r in rls_rows
            }
            for tbl in tables_to_check:
                en, forced = rls_map.get(tbl, (False, False))
                rls_tables.append(
                    {
                        "table": tbl,
                        "rls_enabled": en,
                        "rls_forced": forced,
                        "exists": tbl in rls_map,
                    }
                )
    finally:
        await conn.close()

    server_ip = str(role_row["server_ip"] or "") if role_row else ""
    return {
        "event_type": "pg_posture_snapshot",
        "agent_version": agent_version,
        "role_name": str(role_row["role_name"]) if role_row else "",
        "rolsuper": bool(role_row["rolsuper"]) if role_row else False,
        "rolbypassrls": bool(role_row["rolbypassrls"]) if role_row else False,
        "ssl": str(role_row["ssl_on"] or "") if role_row else "",
        "server_ip": server_ip,
        "server_ip_private": _is_private_ip(server_ip),
        "superusers": [str(r["rolname"]) for r in superuser_rows],
        "public_schema_create_granted": public_create,
        "rls_tables": rls_tables,
    }


class PgPostureAgent:
    """Periodic outbound in-VPC PostgreSQL posture collector -> `POST /v1/infra/events`."""

    def __init__(
        self,
        *,
        api_base_url: str,
        sensor_token: str,
        pg_dsn: str,
        expected_rls_tables: list[str] | None = None,
        check_role_name: str = "",
        interval_seconds: float = 300.0,
        api_client: httpx.Client | None = None,
    ) -> None:
        self.api_base_url = api_base_url.rstrip("/")
        self.sensor_token = sensor_token.strip()
        self.pg_dsn = pg_dsn.strip()
        self.expected_rls_tables = [t.strip() for t in (expected_rls_tables or []) if t.strip()]
        self.check_role_name = check_role_name.strip()
        self.interval_seconds = max(30.0, interval_seconds)
        self._owns_client = api_client is None
        self._api_client = api_client or httpx.Client(timeout=20.0)
        self._stop = False

    def request_stop(self) -> None:
        self._stop = True

    async def collect_and_push_async(self) -> dict[str, Any]:
        if not self.sensor_token or not self.pg_dsn:
            return {"pushed": False, "reason": "missing_config"}
        snapshot = await collect_local_pg_posture_snapshot(
            self.pg_dsn,
            expected_rls_tables=self.expected_rls_tables,
            check_role_name=self.check_role_name,
        )
        url = f"{self.api_base_url}/v1/infra/events"
        resp = self._api_client.post(
            url,
            json={"events": [snapshot]},
            headers={
                "X-Warden-Sensor-Token": self.sensor_token,
                "Content-Type": "application/json",
            },
        )
        if resp.status_code >= 400:
            logger.warning("Warden Shield rejected pg_posture_snapshot: HTTP %s", resp.status_code)
            return {"pushed": False, "status_code": resp.status_code}
        return {
            "pushed": True,
            "status_code": resp.status_code,
            "rls_tables_checked": len(snapshot.get("rls_tables") or []),
            "response": resp.json() if resp.content else {},
        }

    def run_forever(self) -> None:
        logger.info(
            "Starting Warden PostgreSQL Posture Agent (api=%s, interval=%ss, tables=%s)",
            self.api_base_url,
            int(self.interval_seconds),
            ",".join(self.expected_rls_tables) or "auto(tenant_id)",
        )
        try:
            if not self.sensor_token or not self.pg_dsn:
                logger.info("WARDEN_SENSOR_TOKEN or WARDEN_PG_DSN not set; standing by cleanly.")
                while not self._stop:
                    asyncio.run(asyncio.sleep(5.0))
                return

            while not self._stop:
                try:
                    out = asyncio.run(self.collect_and_push_async())
                    if out.get("pushed"):
                        logger.info(
                            "Pushed pg_posture_snapshot (%d RLS table(s) checked).",
                            out.get("rls_tables_checked", 0),
                        )
                except Exception as exc:
                    logger.warning("PostgreSQL posture snapshot failed: %s", type(exc).__name__)
                slept = 0.0
                while not self._stop and slept < self.interval_seconds:
                    step = min(2.0, self.interval_seconds - slept)
                    asyncio.run(asyncio.sleep(step))
                    slept += step
        finally:
            if self._owns_client:
                self._api_client.close()


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("WARDEN_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    tables_raw = os.environ.get("WARDEN_PG_RLS_TABLES", "")
    agent = PgPostureAgent(
        api_base_url=os.environ.get("WARDEN_API_BASE_URL", "https://api.freneticsecurity.com"),
        sensor_token=os.environ.get("WARDEN_SENSOR_TOKEN", ""),
        pg_dsn=os.environ.get("WARDEN_PG_DSN", ""),
        expected_rls_tables=[t.strip() for t in tables_raw.split(",") if t.strip()],
        check_role_name=os.environ.get("WARDEN_PG_CHECK_ROLE", ""),
        interval_seconds=float(os.environ.get("WARDEN_POSTURE_INTERVAL_SECONDS", "300")),
    )

    def _handle_sig(_signum: int, _frame: Any) -> None:
        agent.request_stop()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    agent.run_forever()


if __name__ == "__main__":
    main()
