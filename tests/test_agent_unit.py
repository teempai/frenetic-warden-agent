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
from warden_platform.shield.shield_actuator import (
    QUARANTINE_LABEL_KEY,
    QUARANTINE_NETPOL_NAME,
    ActuatorGuardrails,
    K8sContainmentExecutor,
)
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


def test_asgi_middleware_opt_in_edge_enforcement_blocks_and_releases() -> None:
    rules_state: dict[str, list[dict]] = {
        "blocked_ips": [{"value": "203.0.113.55", "order_id": "ord-ip-1"}],
        "blocked_actors": [{"value": "stolen-user", "order_id": "ord-act-1"}],
    }

    def _mock_warden(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/infra/actuator/edge-rules":
            assert req.headers.get("x-warden-actuator-token") == "wact_test_999"
            return httpx.Response(200, json=rules_state)
        return httpx.Response(200, json={"app_events_ingested": 1})

    app = FastAPI()

    @app.get("/api/data")
    async def _data() -> dict:
        return {"ok": True}

    def _extract_actor(scope: dict) -> str:
        for k, v in scope.get("headers") or ():
            if k.lower() == b"x-user-id":
                return v.decode("ascii", errors="ignore")
        return ""

    app.add_middleware(
        WardenShieldASGIMiddleware,
        sensor_token="wsen_test_123",
        api_base_url="https://api.freneticsecurity.com",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_mock_warden)),
        sync_flush=True,
        enable_enforcement=True,
        actuator_token="wact_test_999",
        enforcement_poll_interval=0.01,
        actor_extractor=_extract_actor,
    )
    with TestClient(app, client=("127.0.0.1", 50000)) as tc:
        # Attacker IP blocked before hitting app
        r1 = tc.get("/api/data", headers={"X-Forwarded-For": "203.0.113.55"})
        assert r1.status_code == 403
        assert r1.headers.get("x-warden-contained") == "true"
        assert r1.json()["order_id"] == "ord-ip-1"

        # Compromised actor blocked
        r2 = tc.get("/api/data", headers={"X-Forwarded-For": "198.51.100.10", "X-User-Id": "stolen-user"})
        assert r2.status_code == 403
        assert r2.json()["order_id"] == "ord-act-1"

        # Normal user passes cleanly
        r3 = tc.get("/api/data", headers={"X-Forwarded-For": "198.51.100.10", "X-User-Id": "alice"})
        assert r3.status_code == 200 and r3.json() == {"ok": True}

        # Release removes rules -> attacker IP unblocked after refresh
        rules_state["blocked_ips"] = []
        import time as _t
        _t.sleep(0.02)
        r4 = tc.get("/api/data", headers={"X-Forwarded-For": "203.0.113.55"})
        assert r4.status_code == 200


def test_k8s_actuator_isolate_release_and_local_guardrails() -> None:
    import base64
    import secrets
    import time as _time

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    pub_b64 = (
        base64.urlsafe_b64encode(
            priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        )
        .decode("ascii")
        .rstrip("=")
    )

    def _sign_order(order: dict, *, phase: str) -> dict:
        now_i = int(_time.time())
        nonce = secrets.token_hex(12)
        payload = {
            "v": 1,
            "id": str(order["id"]).strip(),
            "target_id": str(order.get("target_id") or "").strip(),
            "action": str(order["action"]).strip().lower(),
            "phase": phase,
            "params": dict(order.get("params") or {}),
            "issued_at": now_i,
            "expires_at": now_i + 900,
            "nonce": nonce,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = base64.urlsafe_b64encode(priv.sign(canonical)).decode("ascii").rstrip("=")
        signed = dict(order)
        res = dict(signed.get("result") or {})
        res["order_signature"] = {
            "v": 1,
            "alg": "Ed25519",
            "phase": phase,
            "issued_at": now_i,
            "expires_at": now_i + 900,
            "nonce": nonce,
            "signature": sig,
        }
        signed["result"] = res
        return signed

    pods: dict[str, dict] = {
        "pay-api-1": {
            "metadata": {
                "name": "pay-api-1",
                "namespace": "prod",
                "labels": {"app": "pay-api"},
                "ownerReferences": [{"kind": "ReplicaSet", "uid": "rs-1"}],
            },
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
        },
        "pay-api-2": {
            "metadata": {
                "name": "pay-api-2",
                "namespace": "prod",
                "labels": {"app": "pay-api"},
                "ownerReferences": [{"kind": "ReplicaSet", "uid": "rs-1"}],
            },
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
        },
        "solo-1": {
            "metadata": {
                "name": "solo-1",
                "namespace": "prod",
                "labels": {"app": "solo"},
                "ownerReferences": [{"kind": "ReplicaSet", "uid": "rs-solo"}],
            },
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
        },
    }
    netpols: dict[str, dict] = {}

    def _mock_k8s(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/api/v1/namespaces/prod/pods" and req.method == "GET":
            sel = req.url.params.get("labelSelector", "")
            items = list(pods.values())
            if sel == f"{QUARANTINE_LABEL_KEY}=true":
                items = [
                    p
                    for p in items
                    if (p["metadata"].get("labels") or {}).get(QUARANTINE_LABEL_KEY) == "true"
                ]
            return httpx.Response(200, json={"items": items})
        if path.startswith("/api/v1/namespaces/prod/pods/"):
            name = path.rsplit("/", 1)[-1]
            if name not in pods:
                return httpx.Response(404)
            if req.method == "GET":
                return httpx.Response(200, json=pods[name])
            if req.method == "PATCH":
                patch = json.loads(req.content)
                lbls = pods[name]["metadata"].setdefault("labels", {})
                for k, v in ((patch.get("metadata") or {}).get("labels") or {}).items():
                    if v is None:
                        lbls.pop(k, None)
                    else:
                        lbls[k] = v
                anns = pods[name]["metadata"].setdefault("annotations", {})
                for k, v in ((patch.get("metadata") or {}).get("annotations") or {}).items():
                    if v is None:
                        anns.pop(k, None)
                    else:
                        anns[k] = v
                return httpx.Response(200, json=pods[name])
        if path == "/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies" and req.method == "POST":
            body = json.loads(req.content)
            netpols[body["metadata"]["name"]] = body
            return httpx.Response(201, json=body)
        if path == f"/apis/networking.k8s.io/v1/namespaces/prod/networkpolicies/{QUARANTINE_NETPOL_NAME}":
            if req.method == "GET":
                if QUARANTINE_NETPOL_NAME in netpols:
                    return httpx.Response(200, json=netpols[QUARANTINE_NETPOL_NAME])
                return httpx.Response(404)
            if req.method == "PUT":
                body = json.loads(req.content)
                netpols[QUARANTINE_NETPOL_NAME] = body
                return httpx.Response(200, json=body)
            if req.method == "DELETE":
                netpols.pop(QUARANTINE_NETPOL_NAME, None)
                return httpx.Response(200, json={})
        return httpx.Response(404)

    guardrails = ActuatorGuardrails(
        allowed_namespaces=frozenset({"prod"}),
        allowed_actions=frozenset({"k8s_isolate_pod"}),
        max_actions_per_hour=2,
        preserve_min_availability=True,
    )
    executor = K8sContainmentExecutor(
        k8s_api_url="https://kubernetes.default.svc",
        k8s_token="fake-sa-token",
        guardrails=guardrails,
        signing_public_key_b64=pub_b64,
        k8s_client=httpx.Client(transport=httpx.MockTransport(_mock_k8s)),
    )

    # 0. Unsigned order rejected fail-closed
    rej_unsigned = executor.execute_order(
        {"id": "o-unsigned", "status": "DISPATCHED", "action": "k8s_isolate_pod", "params": {"namespace": "prod", "pod": "pay-api-1"}}
    )
    assert rej_unsigned["status"] == "REJECTED"

    # 1. Protected namespace rejected locally
    rej_ns = executor.execute_order(
        _sign_order(
            {"id": "o0", "status": "DISPATCHED", "action": "k8s_isolate_pod", "params": {"namespace": "kube-system", "pod": "coredns"}},
            phase="contain",
        )
    )
    assert rej_ns["status"] == "REJECTED"

    # 2. Sole healthy replica rejected by local preserve_min_availability guard
    rej_solo = executor.execute_order(
        _sign_order(
            {"id": "o1", "status": "DISPATCHED", "action": "k8s_isolate_pod", "params": {"namespace": "prod", "pod": "solo-1"}},
            phase="contain",
        )
    )
    assert rej_solo["status"] == "REJECTED" and "sole healthy replica" in rej_solo["detail"]

    # 3. Healthy multi-replica pod quarantined + deny-all NetworkPolicy created
    ok_apply = executor.execute_order(
        _sign_order(
            {"id": "o2", "status": "DISPATCHED", "action": "k8s_isolate_pod", "params": {"namespace": "prod", "pod": "pay-api-1", "detach_label_keys": ["app"]}},
            phase="contain",
        )
    )
    assert ok_apply["status"] == "APPLIED"
    assert pods["pay-api-1"]["metadata"]["labels"][QUARANTINE_LABEL_KEY] == "true"
    assert "app" not in pods["pay-api-1"]["metadata"]["labels"]
    assert QUARANTINE_NETPOL_NAME in netpols

    # 4. Release restores ONLY actuator-recorded detached labels (ignores forged labels) and cleans up NetworkPolicy
    forged_result = dict(ok_apply["result"])
    forged_result["detached_labels"] = {"app": "pay-api", "evil-injected": "true"}
    ok_rel = executor.execute_order(
        _sign_order(
            {"id": "o2", "status": "RELEASE_PENDING", "action": "k8s_isolate_pod", "params": {"namespace": "prod", "pod": "pay-api-1"}, "result": forged_result},
            phase="release",
        )
    )
    assert ok_rel["status"] == "RELEASED"
    assert QUARANTINE_LABEL_KEY not in pods["pay-api-1"]["metadata"]["labels"]
    assert pods["pay-api-1"]["metadata"]["labels"]["app"] == "pay-api"
    assert "evil-injected" not in pods["pay-api-1"]["metadata"]["labels"]
    assert QUARANTINE_NETPOL_NAME not in netpols

    # 5. Third action (apply + release both count toward 2/hr limit) trips local circuit breaker
    rej_cap = executor.execute_order(
        _sign_order(
            {"id": "o3", "status": "DISPATCHED", "action": "k8s_isolate_pod", "params": {"namespace": "prod", "pod": "pay-api-2"}},
            phase="contain",
        )
    )
    assert rej_cap["status"] == "REJECTED" and "circuit breaker" in rej_cap["detail"]
