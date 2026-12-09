"""Outbound read-only Kubernetes Cluster Posture Agent (`warden-posture-agent`).

Runs as a lightweight, unprivileged 1-replica Deployment inside ANY Kubernetes cluster
(UpCloud UKS, AWS EKS, GCP GKE, Azure AKS, k3s, or Warden's own UKS cluster).

Security guarantees:
- Zero inbound ports or exposed Kubernetes API server required (100% outbound HTTPS push).
- Uses a strictly read-only ClusterRole with ZERO access to Secrets or ConfigMaps.
- Explicitly allowlists only minimal posture fields before leaving the cluster (never reads
  or transmits container `env`, `envFrom`, secrets, or unrelated annotations).
- Authenticates outbound to `POST /v1/infra/events` using a per-cluster `X-Warden-Sensor-Token`.
"""

from __future__ import annotations

import logging
import os
import signal
import ssl
import sys
import time
from pathlib import Path
from typing import Any

import httpx

try:
    from warden_platform import __version__ as _PKG_VERSION
except Exception:
    _PKG_VERSION = "0.3.1"

__version__ = os.environ.get("WARDEN_AGENT_VERSION", _PKG_VERSION)

logger = logging.getLogger("warden_platform.shield.posture_agent")

_INCLUSTER_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
_INCLUSTER_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
_SYSTEM_NAMESPACES: frozenset[str] = frozenset(
    {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "warden-security",
    }
)
_UPCLOUD_LB_ANNOTATION = "service.beta.kubernetes.io/upcloud-load-balancer-config"


def sanitize_k8s_snapshot(
    *,
    watch_namespaces: list[str],
    sandbox_namespace: str = "",
    deployments: list[dict[str, Any]],
    services: list[dict[str, Any]],
    network_policies: list[dict[str, Any]],
    cilium_policies: list[dict[str, Any]],
    runtime_classes: list[dict[str, Any]],
    roles: list[dict[str, Any]],
    namespaces: list[dict[str, Any]],
    agent_version: str = __version__,
) -> dict[str, Any]:
    """Strip K8s API objects down to strictly allowlisted security-posture fields (zero secrets/env)."""
    clean_deps: list[dict[str, Any]] = []
    for dep in deployments:
        if not isinstance(dep, dict):
            continue
        meta = dep.get("metadata") or {}
        spec = dep.get("spec") or {}
        pod_spec = ((spec.get("template") or {}).get("spec")) or {}
        pod_sc = pod_spec.get("securityContext") or {}
        clean_containers: list[dict[str, Any]] = []
        for c in pod_spec.get("containers") or []:
            if not isinstance(c, dict):
                continue
            sc = c.get("securityContext") or {}
            clean_sc: dict[str, Any] = {}
            for key in (
                "runAsNonRoot",
                "readOnlyRootFilesystem",
                "allowPrivilegeEscalation",
                "privileged",
            ):
                if key in sc:
                    clean_sc[key] = sc[key]
            caps = sc.get("capabilities")
            if isinstance(caps, dict):
                clean_sc["capabilities"] = {
                    k: list(v)
                    for k, v in caps.items()
                    if k in {"drop", "add"} and isinstance(v, list)
                }
            clean_containers.append(
                {
                    "name": str(c.get("name") or ""),
                    "image": str(c.get("image") or ""),
                    "securityContext": clean_sc,
                }
            )
        clean_pod_sc = {
            k: pod_sc[k]
            for k in ("runAsNonRoot", "seccompProfile")
            if k in pod_sc
        }
        clean_deps.append(
            {
                "metadata": {
                    "name": str(meta.get("name") or ""),
                    "namespace": str(meta.get("namespace") or ""),
                },
                "spec": {
                    "replicas": int(spec.get("replicas") or 0),
                    "template": {
                        "spec": {
                            "securityContext": clean_pod_sc,
                            "containers": clean_containers,
                        }
                    },
                },
            }
        )

    clean_svcs: list[dict[str, Any]] = []
    for svc in services:
        if not isinstance(svc, dict):
            continue
        meta = svc.get("metadata") or {}
        ann = meta.get("annotations") or {}
        clean_ann: dict[str, str] = {}
        if _UPCLOUD_LB_ANNOTATION in ann:
            clean_ann[_UPCLOUD_LB_ANNOTATION] = str(ann[_UPCLOUD_LB_ANNOTATION])
        clean_svcs.append(
            {
                "metadata": {
                    "name": str(meta.get("name") or ""),
                    "namespace": str(meta.get("namespace") or ""),
                    "annotations": clean_ann,
                },
                "spec": {
                    "type": str((svc.get("spec") or {}).get("type") or ""),
                },
            }
        )

    clean_netpols: list[dict[str, Any]] = []
    for np in network_policies:
        if not isinstance(np, dict):
            continue
        meta = np.get("metadata") or {}
        spec = np.get("spec") or {}
        clean_netpols.append(
            {
                "metadata": {
                    "name": str(meta.get("name") or ""),
                    "namespace": str(meta.get("namespace") or ""),
                },
                "spec": {
                    "podSelector": spec.get("podSelector") or {},
                    "policyTypes": list(spec.get("policyTypes") or []),
                    "ingress": list(spec.get("ingress") or []),
                    "egress": list(spec.get("egress") or []),
                },
            }
        )

    clean_cilium: list[dict[str, Any]] = []
    for cp in cilium_policies:
        if not isinstance(cp, dict):
            continue
        meta = cp.get("metadata") or {}
        clean_cilium.append(
            {
                "metadata": {
                    "name": str(meta.get("name") or ""),
                    "namespace": str(meta.get("namespace") or ""),
                }
            }
        )

    clean_rcs: list[dict[str, Any]] = []
    for rc in runtime_classes:
        if not isinstance(rc, dict):
            continue
        meta = rc.get("metadata") or {}
        clean_rcs.append(
            {
                "metadata": {"name": str(meta.get("name") or "")},
                "handler": str(rc.get("handler") or ""),
            }
        )

    clean_roles: list[dict[str, Any]] = []
    for role in roles:
        if not isinstance(role, dict):
            continue
        meta = role.get("metadata") or {}
        clean_rules: list[dict[str, Any]] = []
        for rule in role.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            clean_rule: dict[str, Any] = {
                "apiGroups": [str(x) for x in (rule.get("apiGroups") or [])],
                "resources": [str(x) for x in (rule.get("resources") or [])],
                "verbs": [str(x) for x in (rule.get("verbs") or [])],
            }
            if isinstance(rule.get("resourceNames"), list) and rule["resourceNames"]:
                clean_rule["resourceNames"] = [str(x) for x in rule["resourceNames"] if x]
            clean_rules.append(clean_rule)
        clean_roles.append(
            {
                "metadata": {
                    "name": str(meta.get("name") or ""),
                    "namespace": str(meta.get("namespace") or ""),
                },
                "rules": clean_rules,
            }
        )

    clean_ns: list[dict[str, Any]] = []
    for ns in namespaces:
        if not isinstance(ns, dict):
            continue
        meta = ns.get("metadata") or {}
        labels = meta.get("labels") or {}
        psa_labels = {
            str(k): str(v)
            for k, v in labels.items()
            if str(k).startswith("pod-security.kubernetes.io/")
        }
        clean_ns.append(
            {
                "metadata": {
                    "name": str(meta.get("name") or ""),
                    "labels": psa_labels,
                }
            }
        )

    return {
        "event_type": "k8s_posture_snapshot",
        "agent_version": agent_version,
        "watch_namespaces": list(watch_namespaces),
        "sandbox_namespace": sandbox_namespace,
        "deployments": clean_deps,
        "services": clean_svcs,
        "network_policies": clean_netpols,
        "cilium_policies": clean_cilium,
        "runtime_classes": clean_rcs,
        "roles": clean_roles,
        "namespaces": clean_ns,
    }


def collect_local_k8s_snapshot(
    *,
    k8s_api_url: str = "https://kubernetes.default.svc",
    k8s_token: str | None = None,
    k8s_ca_path: Path | None = _INCLUSTER_CA_PATH,
    watch_namespaces: list[str] | None = None,
    sandbox_namespace: str = "",
    k8s_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Read local Kubernetes API with read-only SA credentials and return a sanitized posture snapshot."""
    token = (k8s_token or "").strip()
    if not token:
        if not _INCLUSTER_TOKEN_PATH.is_file():
            raise RuntimeError("In-cluster Kubernetes ServiceAccount token not found.")
        token = _INCLUSTER_TOKEN_PATH.read_text(encoding="utf-8").strip()

    verify_ssl: bool | ssl.SSLContext = True
    if k8s_ca_path and k8s_ca_path.is_file():
        verify_ssl = ssl.create_default_context(cafile=str(k8s_ca_path))

    base = k8s_api_url.rstrip("/")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    owns = k8s_client is None
    client = k8s_client or httpx.Client(timeout=15.0, verify=verify_ssl, follow_redirects=False)

    def _list(path: str, *, optional: bool = False) -> list[dict[str, Any]]:
        resp = client.get(f"{base}{path}", headers=headers)
        if optional and resp.status_code in {403, 404}:
            return []
        resp.raise_for_status()
        body = resp.json()
        return list(body.get("items") or []) if isinstance(body, dict) else []

    try:
        all_ns_objs = _list("/api/v1/namespaces", optional=True)
        ns_by_name = {
            str((ns.get("metadata") or {}).get("name") or ""): ns
            for ns in all_ns_objs
            if (ns.get("metadata") or {}).get("name")
        }

        target_ns = [n.strip() for n in (watch_namespaces or []) if n.strip()]
        if not target_ns:
            target_ns = sorted(
                name for name in ns_by_name if name not in _SYSTEM_NAMESPACES
            )
            if not target_ns:
                target_ns = ["default"]

        clean_sandbox = sandbox_namespace.strip()
        if clean_sandbox and clean_sandbox not in target_ns:
            target_ns.append(clean_sandbox)

        deployments: list[dict[str, Any]] = []
        services: list[dict[str, Any]] = []
        netpols: list[dict[str, Any]] = []
        cilium_pols: list[dict[str, Any]] = []
        roles: list[dict[str, Any]] = []
        selected_ns: list[dict[str, Any]] = []

        for ns_name in target_ns:
            if ns_name in ns_by_name:
                selected_ns.append(ns_by_name[ns_name])
            else:
                r_ns = client.get(f"{base}/api/v1/namespaces/{ns_name}", headers=headers)
                if r_ns.status_code == 200 and isinstance(r_ns.json(), dict):
                    selected_ns.append(r_ns.json())
            deployments.extend(
                _list(f"/apis/apps/v1/namespaces/{ns_name}/deployments", optional=True)
            )
            services.extend(_list(f"/api/v1/namespaces/{ns_name}/services", optional=True))
            netpols.extend(
                _list(
                    f"/apis/networking.k8s.io/v1/namespaces/{ns_name}/networkpolicies",
                    optional=True,
                )
            )
            cilium_pols.extend(
                _list(
                    f"/apis/cilium.io/v2/namespaces/{ns_name}/ciliumnetworkpolicies",
                    optional=True,
                )
            )
            roles.extend(
                _list(
                    f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns_name}/roles",
                    optional=True,
                )
            )

        runtime_classes = _list("/apis/node.k8s.io/v1/runtimeclasses", optional=True)
    finally:
        if owns:
            client.close()

    return sanitize_k8s_snapshot(
        watch_namespaces=target_ns,
        sandbox_namespace=clean_sandbox,
        deployments=deployments,
        services=services,
        network_policies=netpols,
        cilium_policies=cilium_pols,
        runtime_classes=runtime_classes,
        roles=roles,
        namespaces=selected_ns,
    )


class PostureAgent:
    """Periodic outbound Kubernetes posture collector -> `POST /v1/infra/events`."""

    def __init__(
        self,
        *,
        api_base_url: str,
        sensor_token: str,
        watch_namespaces: list[str] | None = None,
        sandbox_namespace: str = "",
        interval_seconds: float = 300.0,
        k8s_api_url: str = "https://kubernetes.default.svc",
        k8s_token: str | None = None,
        k8s_ca_path: Path | None = _INCLUSTER_CA_PATH,
        api_client: httpx.Client | None = None,
        k8s_client: httpx.Client | None = None,
    ) -> None:
        self.api_base_url = api_base_url.rstrip("/")
        self.sensor_token = sensor_token.strip()
        self.watch_namespaces = [n.strip() for n in (watch_namespaces or []) if n.strip()]
        self.sandbox_namespace = sandbox_namespace.strip()
        self.interval_seconds = max(30.0, interval_seconds)
        self.k8s_api_url = k8s_api_url
        self.k8s_token = k8s_token
        self.k8s_ca_path = k8s_ca_path
        self._owns_api_client = api_client is None
        self._api_client = api_client or httpx.Client(timeout=20.0)
        self._k8s_client = k8s_client
        self._stop = False

    def request_stop(self) -> None:
        self._stop = True

    def collect_and_push(self) -> dict[str, Any]:
        if not self.sensor_token:
            return {"pushed": False, "reason": "no_sensor_token"}
        snapshot = collect_local_k8s_snapshot(
            k8s_api_url=self.k8s_api_url,
            k8s_token=self.k8s_token,
            k8s_ca_path=self.k8s_ca_path,
            watch_namespaces=self.watch_namespaces,
            sandbox_namespace=self.sandbox_namespace,
            k8s_client=self._k8s_client,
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
            logger.warning("Warden Shield rejected posture snapshot: HTTP %s", resp.status_code)
            return {"pushed": False, "status_code": resp.status_code}
        return {
            "pushed": True,
            "status_code": resp.status_code,
            "watch_namespaces": snapshot["watch_namespaces"],
            "deployments": len(snapshot["deployments"]),
            "response": resp.json() if resp.content else {},
        }

    def run_forever(self) -> None:
        logger.info(
            "Starting Warden K8s Posture Agent (api=%s, interval=%ss, namespaces=%s)",
            self.api_base_url,
            int(self.interval_seconds),
            ",".join(self.watch_namespaces) or "auto",
        )
        try:
            if not self.sensor_token:
                logger.info("WARDEN_SENSOR_TOKEN is not set; standing by cleanly.")
                while not self._stop:
                    time.sleep(5.0)
                return

            while not self._stop:
                try:
                    out = self.collect_and_push()
                    if out.get("pushed"):
                        logger.info(
                            "Pushed K8s posture snapshot (%d deployments across %s).",
                            out.get("deployments", 0),
                            ",".join(out.get("watch_namespaces") or []),
                        )
                except Exception as exc:
                    logger.warning("Posture snapshot cycle failed: %s", type(exc).__name__)
                slept = 0.0
                while not self._stop and slept < self.interval_seconds:
                    step = min(2.0, self.interval_seconds - slept)
                    time.sleep(step)
                    slept += step
        finally:
            if self._owns_api_client:
                self._api_client.close()


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("WARDEN_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    ns_raw = os.environ.get("WARDEN_WATCH_NAMESPACES", "")
    agent = PostureAgent(
        api_base_url=os.environ.get("WARDEN_API_BASE_URL", "https://api.freneticsecurity.com"),
        sensor_token=os.environ.get("WARDEN_SENSOR_TOKEN", ""),
        watch_namespaces=[n.strip() for n in ns_raw.split(",") if n.strip()],
        sandbox_namespace=os.environ.get("WARDEN_SANDBOX_NAMESPACE", ""),
        interval_seconds=float(os.environ.get("WARDEN_POSTURE_INTERVAL_SECONDS", "300")),
    )

    def _handle_sig(_signum: int, _frame: Any) -> None:
        agent.request_stop()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    agent.run_forever()


if __name__ == "__main__":
    main()
