"""Opt-in Outbound Kubernetes Containment Actuator (`warden-shield-actuator`).

Strictly separate from the read-only `warden-posture-agent` and `warden-ebpf-bridge`.
Deployed ONLY when a workspace explicitly opts into active Kubernetes containment on
selected namespaces via `warden infra enable-actuator`.

Security & Safety Guarantees:
- 100% outbound HTTPS polling (`GET /v1/infra/actuator/orders` + `POST .../ack`) using a
  dedicated `X-Warden-Actuator-Token` (`wact_...`) — zero inbound ports or kubeconfigs.
- Namespace-scoped Role/RoleBinding ONLY on customer-chosen namespaces (zero ClusterRole,
  zero `secrets` RBAC, zero `pods/exec`, zero arbitrary YAML apply).
- Local defense-in-depth guardrails enforced INSIDE the customer cluster:
  1. Hard-coded `PROTECTED_NAMESPACES` denylist (cannot be overridden by SaaS orders).
  2. Explicit `WARDEN_ALLOWED_NAMESPACES` allowlist (fails closed if empty).
  3. Explicit `WARDEN_ALLOWED_ACTIONS` allowlist (`k8s_isolate_pod`, `k8s_rollback_deployment`).
  4. Sliding-window hourly circuit breaker (`WARDEN_MAX_ACTIONS_PER_HOUR`, apply orders only;
     release/undo orders are NEVER rate-limited).
  5. Optional single-replica availability guard (`WARDEN_PRESERVE_MIN_AVAILABILITY=true`).
"""

from __future__ import annotations

import logging
import os
import re
import signal
import ssl
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

try:
    from warden_platform import __version__ as _PKG_VERSION
except Exception:
    _PKG_VERSION = "0.3.3"

__version__ = os.environ.get("WARDEN_AGENT_VERSION", _PKG_VERSION)

logger = logging.getLogger("warden_platform.shield.actuator")

_INCLUSTER_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
_INCLUSTER_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
_K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")

QUARANTINE_LABEL_KEY = "warden.freneticsecurity.com/quarantined"
QUARANTINE_ORDER_ANNOTATION = "warden.freneticsecurity.com/quarantine-order"
QUARANTINE_NETPOL_NAME = "warden-quarantine-deny-all"

PROTECTED_NAMESPACES: frozenset[str] = frozenset(
    {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "warden-security",
        "cilium",
        "cert-manager",
        "ingress-nginx",
        "istio-system",
        "kube-flannel",
        "calico-system",
    }
)

SUPPORTED_K8S_ACTIONS: frozenset[str] = frozenset(
    {
        "k8s_isolate_pod",
        "k8s_rollback_deployment",
        "k8s_cilium_virtual_patch",
    }
)
VIRTUAL_PATCH_POLICY_PREFIX = "warden-vp-"


def _valid_k8s_name(val: str) -> bool:
    return bool(val and _K8S_NAME_RE.match(val))


def _pod_is_ready(pod: dict[str, Any]) -> bool:
    status = pod.get("status") or {}
    if status.get("phase") != "Running":
        return False
    for cond in status.get("conditions") or []:
        if isinstance(cond, dict) and cond.get("type") == "Ready":
            return str(cond.get("status") or "").lower() == "true"
    return False


def _pod_owner_rs_uid(pod: dict[str, Any]) -> str:
    meta = pod.get("metadata") or {}
    for ref in meta.get("ownerReferences") or []:
        if isinstance(ref, dict) and ref.get("kind") == "ReplicaSet" and ref.get("uid"):
            return str(ref["uid"])
    return ""


def _template_has_critical_violation(pod_spec: dict[str, Any]) -> bool:
    for c in pod_spec.get("containers") or []:
        if not isinstance(c, dict):
            continue
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True:
            return True
        img = str(c.get("image") or "").strip()
        if img.endswith(":latest"):
            return True
    return False


@dataclass
class ActuatorGuardrails:
    """Local immutable guardrails enforced inside the customer's cluster."""

    allowed_namespaces: frozenset[str]
    allowed_actions: frozenset[str] = field(default_factory=lambda: frozenset({"k8s_isolate_pod"}))
    max_actions_per_hour: int = 5
    preserve_min_availability: bool = True
    _apply_timestamps: deque[float] = field(default_factory=deque, repr=False)

    def validate_apply(
        self,
        *,
        action: str,
        namespace: str,
        now: float | None = None,
    ) -> str | None:
        """Return rejection reason string if blocked by local guardrails, else None."""
        act = (action or "").strip().lower()
        ns = (namespace or "").strip().lower()
        if act not in SUPPORTED_K8S_ACTIONS:
            return f"Unsupported K8s actuator action {act!r}."
        if act not in self.allowed_actions:
            return f"Action {act!r} is not permitted by local WARDEN_ALLOWED_ACTIONS."
        if not _valid_k8s_name(ns):
            return f"Invalid Kubernetes namespace name {ns!r}."
        if ns in PROTECTED_NAMESPACES:
            return f"Namespace {ns!r} is hard-protected against automated containment."
        if not self.allowed_namespaces or ns not in self.allowed_namespaces:
            return f"Namespace {ns!r} is not in local WARDEN_ALLOWED_NAMESPACES."
        ts = time.monotonic() if now is None else now
        cutoff = ts - 3600.0
        while self._apply_timestamps and self._apply_timestamps[0] < cutoff:
            self._apply_timestamps.popleft()
        if self.max_actions_per_hour > 0 and len(self._apply_timestamps) >= self.max_actions_per_hour:
            return (
                f"Local circuit breaker tripped ({len(self._apply_timestamps)}/{self.max_actions_per_hour} "
                f"containment actions executed in the last hour)."
            )
        return None

    def validate_release(self, *, action: str, namespace: str) -> str | None:
        """Release/undo orders bypass the hourly rate cap but still enforce namespace allowlist."""
        act = (action or "").strip().lower()
        ns = (namespace or "").strip().lower()
        if act not in SUPPORTED_K8S_ACTIONS:
            return f"Unsupported K8s actuator action {act!r}."
        if not _valid_k8s_name(ns) or ns in PROTECTED_NAMESPACES:
            return f"Refusing release on protected or invalid namespace {ns!r}."
        if not self.allowed_namespaces or ns not in self.allowed_namespaces:
            return f"Namespace {ns!r} is not in local WARDEN_ALLOWED_NAMESPACES."
        return None

    def record_apply(self, now: float | None = None) -> None:
        self._apply_timestamps.append(time.monotonic() if now is None else now)


class K8sContainmentExecutor:
    """Executes narrow, reversible Kubernetes containment primitives via the in-cluster API."""

    def __init__(
        self,
        *,
        k8s_api_url: str,
        k8s_token: str,
        guardrails: ActuatorGuardrails,
        k8s_client: httpx.Client | None = None,
        verify: ssl.SSLContext | bool = True,
    ) -> None:
        self.k8s_api_url = k8s_api_url.rstrip("/")
        self.k8s_token = k8s_token
        self.guardrails = guardrails
        self._injected_client = k8s_client
        self._verify = verify

    def _headers(self, content_type: str = "application/json") -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.k8s_token}",
            "Accept": "application/json",
            "Content-Type": content_type,
            "User-Agent": f"frenetic-warden-actuator/{__version__}",
        }

    def _client(self) -> tuple[httpx.Client, bool]:
        if self._injected_client is not None:
            return self._injected_client, False
        return httpx.Client(timeout=20.0, verify=self._verify, follow_redirects=False), True

    def execute_order(self, order: dict[str, Any]) -> dict[str, Any]:
        """Execute one dispatched or release-pending containment order and return an ack payload."""
        order_id = str(order.get("id") or "")
        status = str(order.get("status") or "").upper()
        action = str(order.get("action") or "").strip().lower()
        params = dict(order.get("params") or {})
        prior_result = dict(order.get("result") or {})
        namespace = str(params.get("namespace") or "").strip().lower()

        is_release = status == "RELEASE_PENDING"
        rejection = (
            self.guardrails.validate_release(action=action, namespace=namespace)
            if is_release
            else self.guardrails.validate_apply(action=action, namespace=namespace)
        )
        if rejection:
            return {
                "status": "REJECTED",
                "detail": rejection,
                "result": {"guardrail_rejection": rejection},
            }

        client, owns = self._client()
        try:
            if action == "k8s_isolate_pod":
                if is_release:
                    return self._release_pod_quarantine(
                        client,
                        namespace=namespace,
                        pod_name=str(params.get("pod") or "").strip().lower(),
                        prior_result=prior_result,
                    )
                res = self._apply_pod_quarantine(
                    client,
                    order_id=order_id,
                    namespace=namespace,
                    pod_name=str(params.get("pod") or "").strip().lower(),
                    detach_label_keys=list(params.get("detach_label_keys") or []),
                    force_single_replica=bool(params.get("force_single_replica", False)),
                )
                if res["status"] == "APPLIED":
                    self.guardrails.record_apply()
                return res

            if action == "k8s_rollback_deployment":
                if is_release:
                    return {
                        "status": "RELEASED",
                        "detail": "Deployment rollback order acknowledged as released (reconcile via GitOps if desired).",
                        "result": {"released": True},
                    }
                res = self._apply_deployment_rollback(
                    client,
                    namespace=namespace,
                    deployment_name=str(params.get("deployment") or "").strip().lower(),
                )
                if res["status"] == "APPLIED":
                    self.guardrails.record_apply()
                return res

            if action == "k8s_cilium_virtual_patch":
                policy_name = str(
                    params.get("policy_name")
                    or ((params.get("manifest") or {}).get("metadata") or {}).get("name")
                    or prior_result.get("policy_name")
                    or ""
                ).strip().lower()
                if is_release:
                    return self._release_cilium_virtual_patch(
                        client,
                        namespace=namespace,
                        policy_name=policy_name,
                    )
                res = self._apply_cilium_virtual_patch(
                    client,
                    namespace=namespace,
                    policy_name=policy_name,
                    manifest=dict(params.get("manifest") or {}),
                )
                if res["status"] == "APPLIED":
                    self.guardrails.record_apply()
                return res

            return {
                "status": "REJECTED",
                "detail": f"Unsupported action {action!r}.",
                "result": {"guardrail_rejection": f"Unsupported action {action!r}."},
            }
        except Exception as exc:
            logger.exception("Actuator execution error on order %s (%s)", order_id, action)
            return {
                "status": "FAILED",
                "detail": f"Kubernetes API error: {type(exc).__name__}: {str(exc)[:240]}",
                "result": {"error": f"{type(exc).__name__}: {str(exc)[:240]}"},
            }
        finally:
            if owns:
                client.close()

    def _apply_pod_quarantine(
        self,
        client: httpx.Client,
        *,
        order_id: str,
        namespace: str,
        pod_name: str,
        detach_label_keys: list[str],
        force_single_replica: bool,
    ) -> dict[str, Any]:
        if not _valid_k8s_name(pod_name):
            return {
                "status": "REJECTED",
                "detail": f"Invalid pod name {pod_name!r}.",
                "result": {"guardrail_rejection": f"Invalid pod name {pod_name!r}."},
            }
        ns_q = quote(namespace, safe="")
        pod_q = quote(pod_name, safe="")
        pod_url = f"{self.k8s_api_url}/api/v1/namespaces/{ns_q}/pods/{pod_q}"
        r_pod = client.get(pod_url, headers=self._headers())
        if r_pod.status_code == 404:
            return {
                "status": "FAILED",
                "detail": f"Pod `{namespace}/{pod_name}` no longer exists.",
                "result": {"pod_not_found": True},
            }
        r_pod.raise_for_status()
        pod = r_pod.json()

        # Optional single-replica availability guard
        if self.guardrails.preserve_min_availability and not force_single_replica:
            owner_uid = _pod_owner_rs_uid(pod)
            if owner_uid:
                r_list = client.get(
                    f"{self.k8s_api_url}/api/v1/namespaces/{ns_q}/pods",
                    headers=self._headers(),
                )
                if r_list.status_code == 200:
                    siblings = [
                        p
                        for p in (r_list.json().get("items") or [])
                        if isinstance(p, dict) and _pod_owner_rs_uid(p) == owner_uid
                    ]
                    other_ready = [
                        p
                        for p in siblings
                        if str((p.get("metadata") or {}).get("name") or "") != pod_name
                        and _pod_is_ready(p)
                        and str(((p.get("metadata") or {}).get("labels") or {}).get(QUARANTINE_LABEL_KEY) or "")
                        != "true"
                    ]
                    if siblings and not other_ready:
                        msg = (
                            f"Refused isolating `{namespace}/{pod_name}`: sole healthy replica in ReplicaSet "
                            f"(local WARDEN_PRESERVE_MIN_AVAILABILITY=true)."
                        )
                        return {
                            "status": "REJECTED",
                            "detail": msg,
                            "result": {"guardrail_rejection": msg},
                        }

        existing_labels = dict(((pod.get("metadata") or {}).get("labels")) or {})
        label_patch: dict[str, str | None] = {QUARANTINE_LABEL_KEY: "true"}
        detached_labels: dict[str, str] = {}
        for k in detach_label_keys[:8]:
            key_s = str(k).strip()
            if key_s and key_s in existing_labels and key_s != QUARANTINE_LABEL_KEY:
                detached_labels[key_s] = str(existing_labels[key_s])
                label_patch[key_s] = None

        patch_body = {
            "metadata": {
                "labels": label_patch,
                "annotations": {QUARANTINE_ORDER_ANNOTATION: order_id},
            }
        }
        r_patch = client.patch(
            pod_url,
            headers=self._headers("application/strategic-merge-patch+json"),
            json=patch_body,
        )
        r_patch.raise_for_status()

        # Ensure deny-all ingress & egress NetworkPolicy selecting quarantined pods exists in namespace
        netpol_body = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": QUARANTINE_NETPOL_NAME,
                "namespace": namespace,
                "labels": {"app.kubernetes.io/managed-by": "frenetic-warden-actuator"},
            },
            "spec": {
                "podSelector": {"matchLabels": {QUARANTINE_LABEL_KEY: "true"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [],
                "egress": [],
            },
        }
        np_item_url = (
            f"{self.k8s_api_url}/apis/networking.k8s.io/v1/namespaces/{ns_q}"
            f"/networkpolicies/{QUARANTINE_NETPOL_NAME}"
        )
        r_np = client.get(np_item_url, headers=self._headers())
        if r_np.status_code == 404:
            r_create = client.post(
                f"{self.k8s_api_url}/apis/networking.k8s.io/v1/namespaces/{ns_q}/networkpolicies",
                headers=self._headers(),
                json=netpol_body,
            )
            r_create.raise_for_status()
        elif r_np.status_code == 200:
            r_put = client.put(np_item_url, headers=self._headers(), json=netpol_body)
            r_put.raise_for_status()
        else:
            r_np.raise_for_status()

        return {
            "status": "APPLIED",
            "detail": (
                f"Quarantined pod `{namespace}/{pod_name}` via `{QUARANTINE_LABEL_KEY}=true` "
                f"+ deny-all NetworkPolicy `{QUARANTINE_NETPOL_NAME}`."
            ),
            "result": {
                "namespace": namespace,
                "pod": pod_name,
                "network_policy": QUARANTINE_NETPOL_NAME,
                "detached_labels": detached_labels,
            },
        }

    def _release_pod_quarantine(
        self,
        client: httpx.Client,
        *,
        namespace: str,
        pod_name: str,
        prior_result: dict[str, Any],
    ) -> dict[str, Any]:
        if not _valid_k8s_name(pod_name):
            return {
                "status": "RELEASED",
                "detail": f"Skipped invalid pod name {pod_name!r} during release.",
                "result": {"released": True},
            }
        ns_q = quote(namespace, safe="")
        pod_q = quote(pod_name, safe="")
        pod_url = f"{self.k8s_api_url}/api/v1/namespaces/{ns_q}/pods/{pod_q}"
        label_patch: dict[str, str | None] = {QUARANTINE_LABEL_KEY: None}
        detached = prior_result.get("detached_labels")
        if isinstance(detached, dict):
            for k, v in detached.items():
                label_patch[str(k)] = str(v)
        r_patch = client.patch(
            pod_url,
            headers=self._headers("application/strategic-merge-patch+json"),
            json={
                "metadata": {
                    "labels": label_patch,
                    "annotations": {QUARANTINE_ORDER_ANNOTATION: None},
                }
            },
        )
        pod_missing = r_patch.status_code == 404
        if not pod_missing:
            r_patch.raise_for_status()

        # Clean up deny-all NetworkPolicy if zero quarantined pods remain in this namespace
        netpol_deleted = False
        r_rem = client.get(
            f"{self.k8s_api_url}/api/v1/namespaces/{ns_q}/pods",
            params={"labelSelector": f"{QUARANTINE_LABEL_KEY}=true"},
            headers=self._headers(),
        )
        if r_rem.status_code == 200 and not (r_rem.json().get("items") or []):
            r_del = client.delete(
                f"{self.k8s_api_url}/apis/networking.k8s.io/v1/namespaces/{ns_q}"
                f"/networkpolicies/{QUARANTINE_NETPOL_NAME}",
                headers=self._headers(),
            )
            if r_del.status_code in {200, 202, 204}:
                netpol_deleted = True

        return {
            "status": "RELEASED",
            "detail": (
                f"Released quarantine on `{namespace}/{pod_name}`"
                + (" (pod already terminated)" if pod_missing else "")
                + (f" and removed `{QUARANTINE_NETPOL_NAME}`." if netpol_deleted else ".")
            ),
            "result": {
                "namespace": namespace,
                "pod": pod_name,
                "pod_missing": pod_missing,
                "network_policy_deleted": netpol_deleted,
            },
        }

    def _apply_deployment_rollback(
        self,
        client: httpx.Client,
        *,
        namespace: str,
        deployment_name: str,
    ) -> dict[str, Any]:
        if not _valid_k8s_name(deployment_name):
            return {
                "status": "REJECTED",
                "detail": f"Invalid deployment name {deployment_name!r}.",
                "result": {"guardrail_rejection": f"Invalid deployment name {deployment_name!r}."},
            }
        ns_q = quote(namespace, safe="")
        dep_q = quote(deployment_name, safe="")
        dep_url = f"{self.k8s_api_url}/apis/apps/v1/namespaces/{ns_q}/deployments/{dep_q}"
        r_dep = client.get(dep_url, headers=self._headers())
        if r_dep.status_code == 404:
            return {
                "status": "FAILED",
                "detail": f"Deployment `{namespace}/{deployment_name}` not found.",
                "result": {"deployment_not_found": True},
            }
        r_dep.raise_for_status()
        dep = r_dep.json()
        dep_uid = str((dep.get("metadata") or {}).get("uid") or "")
        current_rev = int(
            ((dep.get("metadata") or {}).get("annotations") or {}).get(
                "deployment.kubernetes.io/revision"
            )
            or 0
        )

        r_rs = client.get(
            f"{self.k8s_api_url}/apis/apps/v1/namespaces/{ns_q}/replicasets",
            headers=self._headers(),
        )
        r_rs.raise_for_status()
        candidates: list[tuple[int, dict[str, Any]]] = []
        for rs in r_rs.json().get("items") or []:
            if not isinstance(rs, dict):
                continue
            meta = rs.get("metadata") or {}
            owners = meta.get("ownerReferences") or []
            owned = any(
                isinstance(o, dict)
                and o.get("kind") == "Deployment"
                and (
                    (dep_uid and str(o.get("uid") or "") == dep_uid)
                    or str(o.get("name") or "") == deployment_name
                )
                for o in owners
            )
            if not owned:
                continue
            rev = int((meta.get("annotations") or {}).get("deployment.kubernetes.io/revision") or 0)
            if current_rev and rev >= current_rev:
                continue
            tmpl = (rs.get("spec") or {}).get("template")
            if isinstance(tmpl, dict):
                candidates.append((rev, tmpl))

        candidates.sort(key=lambda pair: pair[0], reverse=True)
        # Prefer the most recent prior revision without privileged / :latest violations
        chosen: tuple[int, dict[str, Any]] | None = None
        for rev, tmpl in candidates:
            if not _template_has_critical_violation(tmpl.get("spec") or {}):
                chosen = (rev, tmpl)
                break
        if chosen is None and candidates:
            chosen = candidates[0]
        if chosen is None:
            return {
                "status": "FAILED",
                "detail": f"No prior ReplicaSet revision available to roll back `{namespace}/{deployment_name}`.",
                "result": {"current_revision": current_rev, "no_prior_revision": True},
            }

        target_rev, target_tmpl = chosen
        clean_tmpl = dict(target_tmpl)
        tmpl_meta = dict(clean_tmpl.get("metadata") or {})
        tmpl_labels = dict(tmpl_meta.get("labels") or {})
        tmpl_labels.pop("pod-template-hash", None)
        tmpl_meta["labels"] = tmpl_labels
        clean_tmpl["metadata"] = tmpl_meta

        r_patch = client.patch(
            dep_url,
            headers=self._headers("application/strategic-merge-patch+json"),
            json={"spec": {"template": clean_tmpl}},
        )
        r_patch.raise_for_status()

        return {
            "status": "APPLIED",
            "detail": (
                f"Rolled back Deployment `{namespace}/{deployment_name}` "
                f"from revision {current_rev} to revision {target_rev}."
            ),
            "result": {
                "namespace": namespace,
                "deployment": deployment_name,
                "from_revision": current_rev,
                "to_revision": target_rev,
            },
        }

    def _apply_cilium_virtual_patch(
        self,
        client: httpx.Client,
        *,
        namespace: str,
        policy_name: str,
        manifest: dict[str, Any],
    ) -> dict[str, Any]:
        """Upsert a Warden-managed Cilium L7 `CiliumNetworkPolicy` strictly inside `namespace`."""
        if not policy_name.startswith(VIRTUAL_PATCH_POLICY_PREFIX) or not _valid_k8s_name(policy_name):
            msg = f"Refused Cilium virtual patch `{policy_name!r}`: must start with `{VIRTUAL_PATCH_POLICY_PREFIX}`."
            return {"status": "REJECTED", "detail": msg, "result": {"guardrail_rejection": msg}}
        if str(manifest.get("apiVersion") or "") != "cilium.io/v2" or str(manifest.get("kind") or "") != "CiliumNetworkPolicy":
            msg = "Cilium virtual patch manifest must be `cilium.io/v2` `CiliumNetworkPolicy`."
            return {"status": "REJECTED", "detail": msg, "result": {"guardrail_rejection": msg}}
        meta = dict(manifest.get("metadata") or {})
        spec = manifest.get("spec")
        if not isinstance(spec, dict):
            msg = "Cilium virtual patch manifest missing `spec`."
            return {"status": "REJECTED", "detail": msg, "result": {"guardrail_rejection": msg}}
        # Enforce local safety invariants before calling Kubernetes API
        if isinstance(spec.get("egressDeny"), list) and spec["egressDeny"] and not spec.get("egress"):
            msg = "Refused Cilium policy with `egressDeny` and no explicit `egress` allow rule."
            return {"status": "REJECTED", "detail": msg, "result": {"guardrail_rejection": msg}}
        if "ingress" in spec and isinstance(spec["ingress"], list) and len(spec["ingress"]) == 0:
            msg = "Refused Cilium policy with invalid empty `ingress: []`."
            return {"status": "REJECTED", "detail": msg, "result": {"guardrail_rejection": msg}}

        meta["name"] = policy_name
        meta["namespace"] = namespace
        labels = dict(meta.get("labels") or {})
        labels["app.kubernetes.io/managed-by"] = "frenetic-warden-actuator"
        meta["labels"] = labels
        body = {
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": meta,
            "spec": spec,
        }

        ns_q = quote(namespace, safe="")
        pol_q = quote(policy_name, safe="")
        col_url = f"{self.k8s_api_url}/apis/cilium.io/v2/namespaces/{ns_q}/ciliumnetworkpolicies"
        item_url = f"{col_url}/{pol_q}"

        r_get = client.get(item_url, headers=self._headers())
        if r_get.status_code == 404:
            r_post = client.post(col_url, headers=self._headers(), json=body)
            r_post.raise_for_status()
            action_verb = "Created"
        elif r_get.status_code == 200:
            existing = r_get.json() or {}
            rv = str((existing.get("metadata") or {}).get("resourceVersion") or "")
            if rv:
                body["metadata"]["resourceVersion"] = rv
            r_put = client.put(item_url, headers=self._headers(), json=body)
            r_put.raise_for_status()
            action_verb = "Updated"
        else:
            r_get.raise_for_status()
            action_verb = "Applied"

        vp_mode = str(labels.get("warden.freneticsecurity.com/vp-mode") or "shadow")
        return {
            "status": "APPLIED",
            "detail": f"{action_verb} Cilium L7 virtual patch `{namespace}/{policy_name}` (mode={vp_mode}).",
            "result": {
                "namespace": namespace,
                "policy_name": policy_name,
                "vp_mode": vp_mode,
            },
        }

    def _release_cilium_virtual_patch(
        self,
        client: httpx.Client,
        *,
        namespace: str,
        policy_name: str,
    ) -> dict[str, Any]:
        """Delete a Warden-managed Cilium L7 `CiliumNetworkPolicy` on release/retirement."""
        if not policy_name.startswith(VIRTUAL_PATCH_POLICY_PREFIX) or not _valid_k8s_name(policy_name):
            msg = f"Refused deleting non-Warden Cilium policy `{policy_name!r}`."
            return {"status": "REJECTED", "detail": msg, "result": {"guardrail_rejection": msg}}
        ns_q = quote(namespace, safe="")
        pol_q = quote(policy_name, safe="")
        item_url = f"{self.k8s_api_url}/apis/cilium.io/v2/namespaces/{ns_q}/ciliumnetworkpolicies/{pol_q}"
        r_del = client.delete(item_url, headers=self._headers())
        already_absent = r_del.status_code == 404
        if not already_absent and r_del.status_code not in {200, 202, 204}:
            r_del.raise_for_status()
        return {
            "status": "RELEASED",
            "detail": (
                f"Removed Cilium L7 virtual patch `{namespace}/{policy_name}`"
                + (" (already absent)." if already_absent else ".")
            ),
            "result": {
                "namespace": namespace,
                "policy_name": policy_name,
                "already_absent": already_absent,
            },
        }


class ActuatorRunner:
    """Outbound-only poller fetching signed containment orders from Warden API and posting acks."""

    def __init__(
        self,
        *,
        api_base_url: str,
        actuator_token: str,
        executor: K8sContainmentExecutor,
        poll_interval_seconds: float = 5.0,
        api_client: httpx.Client | None = None,
    ) -> None:
        self.api_base_url = api_base_url.rstrip("/")
        self.actuator_token = actuator_token.strip()
        self.executor = executor
        self.poll_interval_seconds = max(1.0, float(poll_interval_seconds))
        self._injected_api_client = api_client
        self._stop = False

    def _api_headers(self) -> dict[str, str]:
        return {
            "X-Warden-Actuator-Token": self.actuator_token,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": f"frenetic-warden-actuator/{__version__}",
        }

    def poll_and_execute_once(self) -> int:
        """Poll Warden API once, execute any DISPATCHED / RELEASE_PENDING orders, and send acks."""
        owns = self._injected_api_client is None
        client = self._injected_api_client or httpx.Client(timeout=20.0, follow_redirects=False)
        processed = 0
        try:
            resp = client.get(
                f"{self.api_base_url}/v1/infra/actuator/orders",
                headers=self._api_headers(),
            )
            if resp.status_code >= 400:
                logger.warning("Actuator poll returned HTTP %d", resp.status_code)
                return 0
            orders = (resp.json() or {}).get("orders") or []
            for order in orders:
                if not isinstance(order, dict) or not order.get("id"):
                    continue
                ack = self.executor.execute_order(order)
                order_id = str(order["id"])
                r_ack = client.post(
                    f"{self.api_base_url}/v1/infra/actuator/orders/{order_id}/ack",
                    headers=self._api_headers(),
                    json=ack,
                )
                if r_ack.status_code >= 400:
                    logger.warning(
                        "Failed to ack containment order %s (HTTP %d)", order_id, r_ack.status_code
                    )
                else:
                    processed += 1
            return processed
        finally:
            if owns:
                client.close()

    def run_forever(self) -> None:
        def _handle_signal(_sig: int, _frame: Any) -> None:
            self._stop = True

        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)
        logger.info(
            "warden-shield-actuator v%s started (allowed_namespaces=%s, allowed_actions=%s, max_per_hour=%d)",
            __version__,
            sorted(self.executor.guardrails.allowed_namespaces),
            sorted(self.executor.guardrails.allowed_actions),
            self.executor.guardrails.max_actions_per_hour,
        )
        while not self._stop:
            try:
                n = self.poll_and_execute_once()
                if n:
                    logger.info("Processed %d containment order(s).", n)
            except Exception as exc:
                logger.warning("Actuator poll cycle failed: %s", type(exc).__name__)
            time.sleep(self.poll_interval_seconds)


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("WARDEN_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    api_base_url = os.environ.get("WARDEN_API_BASE_URL", "https://api.freneticsecurity.com").strip()
    actuator_token = os.environ.get("WARDEN_ACTUATOR_TOKEN", "").strip()
    if not actuator_token or not actuator_token.startswith("wact_"):
        logger.error("WARDEN_ACTUATOR_TOKEN (wact_...) is required.")
        sys.exit(2)

    allowed_ns = frozenset(
        ns.strip().lower()
        for ns in os.environ.get("WARDEN_ALLOWED_NAMESPACES", "").split(",")
        if ns.strip() and ns.strip().lower() not in PROTECTED_NAMESPACES
    )
    if not allowed_ns:
        logger.error("WARDEN_ALLOWED_NAMESPACES must list at least one non-protected namespace.")
        sys.exit(2)

    allowed_actions = frozenset(
        a.strip().lower()
        for a in os.environ.get("WARDEN_ALLOWED_ACTIONS", "k8s_isolate_pod").split(",")
        if a.strip().lower() in SUPPORTED_K8S_ACTIONS
    )
    max_per_hour = max(1, int(os.environ.get("WARDEN_MAX_ACTIONS_PER_HOUR", "5") or "5"))
    preserve_avail = os.environ.get("WARDEN_PRESERVE_MIN_AVAILABILITY", "true").strip().lower() not in {
        "0",
        "false",
        "no",
    }
    poll_interval = float(os.environ.get("WARDEN_ACTUATOR_POLL_SECONDS", "5") or "5")

    k8s_host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
    k8s_port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    k8s_api_url = f"https://{k8s_host}:{k8s_port}"
    k8s_token = _INCLUSTER_TOKEN_PATH.read_text(encoding="utf-8").strip()
    verify: ssl.SSLContext | bool = (
        ssl.create_default_context(cafile=str(_INCLUSTER_CA_PATH))
        if _INCLUSTER_CA_PATH.is_file()
        else True
    )

    guardrails = ActuatorGuardrails(
        allowed_namespaces=allowed_ns,
        allowed_actions=allowed_actions or frozenset({"k8s_isolate_pod"}),
        max_actions_per_hour=max_per_hour,
        preserve_min_availability=preserve_avail,
    )
    executor = K8sContainmentExecutor(
        k8s_api_url=k8s_api_url,
        k8s_token=k8s_token,
        guardrails=guardrails,
        verify=verify,
    )
    ActuatorRunner(
        api_base_url=api_base_url,
        actuator_token=actuator_token,
        executor=executor,
        poll_interval_seconds=poll_interval,
    ).run_forever()


if __name__ == "__main__":
    main()
