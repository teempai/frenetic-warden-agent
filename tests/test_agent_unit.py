"""Standalone unit and zero-backend isolation tests for `frenetic-warden-agent`."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from warden_platform.shield.app_middleware import (
    WardenShieldASGIMiddleware,
    looks_like_id_resource_path,
    render_app_sdk_snippet,
)
from warden_platform.shield.ebpf_parser import parse_tetragon_event_raw
from warden_platform.shield.posture_agent import sanitize_k8s_snapshot
from warden_platform.shield.tetragon_bridge import filter_raw_tetragon_lines

REPO_ROOT = Path(__file__).resolve().parents[1]
SHIELD_DIR = REPO_ROOT / "src" / "warden_platform" / "shield"


def test_zero_backend_imports() -> None:
    """Every module in this public repo must import only stdlib, httpx, asyncpg, or local shield helpers."""
    allowed_internal = {"warden_platform", "warden_platform.shield", "warden_platform.shield.ebpf_parser"}
    for py_file in sorted(SHIELD_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            else:
                continue
            for imp in names:
                if imp.startswith("warden_platform"):
                    assert imp in allowed_internal, f"{py_file.name} imports disallowed module {imp}"


def test_k8s_sanitizer_strips_all_secrets_and_env() -> None:
    snap = sanitize_k8s_snapshot(
        watch_namespaces=["app-prod"],
        deployments=[
            {
                "metadata": {
                    "name": "api",
                    "namespace": "app-prod",
                    "annotations": {"secret-note": "DO_NOT_LEAK_ANNOTATION"},
                },
                "spec": {
                    "replicas": 2,
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "api",
                                    "image": "ghcr.io/acme/api:v1",
                                    "env": [{"name": "DB_PASSWORD", "value": "SUPER_SECRET_VALUE"}],
                                    "envFrom": [{"secretRef": {"name": "db-secret"}}],
                                    "securityContext": {
                                        "runAsNonRoot": True,
                                        "readOnlyRootFilesystem": True,
                                        "allowPrivilegeEscalation": False,
                                        "capabilities": {"drop": ["ALL"]},
                                    },
                                }
                            ]
                        }
                    },
                },
            }
        ],
        services=[],
        network_policies=[],
        cilium_policies=[],
        roles=[],
        runtime_classes=[],
        namespaces=[],
    )
    serialized = json.dumps(snap)
    assert "SUPER_SECRET_VALUE" not in serialized
    assert "DO_NOT_LEAK_ANNOTATION" not in serialized
    assert "db-secret" not in serialized
    assert snap["event_type"] == "k8s_posture_snapshot"
    assert len(snap["deployments"]) == 1


def test_tetragon_parser_and_filter() -> None:
    raw = {
        "process_kprobe": {
            "policy_name": "warden-metadata-ssrf-enforce",
            "function_name": "tcp_connect",
            "action": "KPROBE_ACTION_SIGKILL",
            "process": {
                "binary": "/usr/bin/curl",
                "pod": {"namespace": "app-prod", "name": "api-0"},
            },
            "args": [{"sock_arg": {"daddr": "169.254.169.254", "dport": 80}}],
        }
    }
    parsed = parse_tetragon_event_raw(raw)
    assert parsed is not None
    assert parsed["rule_id"] == "ebpf-metadata-ssrf-attempt"
    assert parsed["evidence"]["kernel_enforced"] is True
    kept = filter_raw_tetragon_lines([json.dumps(raw)])
    assert len(kept) == 1


def test_asgi_middleware_emits_zero_body_metadata_events() -> None:
    assert looks_like_id_resource_path(f"/api/orders/{uuid4()}") is True
    assert looks_like_id_resource_path("/favicon.ico") is False
    assert "WardenShieldASGIMiddleware" in render_app_sdk_snippet(
        framework="fastapi", api_base_url="https://api.freneticsecurity.com", target_key="my-app"
    )["snippet"]

    captured: list[dict] = []

    def _mock_warden(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("x-warden-sensor-token") == "wsen_test_123"
        captured.append(json.loads(req.content))
        return httpx.Response(200, json={"app_events_ingested": 1})

    app = FastAPI()

    @app.get("/api/items/{item_id}")
    async def _item(item_id: str) -> dict:
        raise HTTPException(status_code=404, detail="Not found")

    app.add_middleware(
        WardenShieldASGIMiddleware,
        sensor_token="wsen_test_123",
        api_base_url="https://api.freneticsecurity.com",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_mock_warden)),
        sync_flush=True,
    )
    with TestClient(app) as tc:
        r = tc.get(f"/api/items/{uuid4()}")
        assert r.status_code == 404

    assert len(captured) == 1
    ev = captured[0]["events"][0]
    assert ev["event_type"] == "app_event"
    assert ev["category"] == "resource_enum_404"
    assert ev["status_code"] == 404
