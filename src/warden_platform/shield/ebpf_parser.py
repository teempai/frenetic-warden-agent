"""Zero-backend Cilium Tetragon eBPF event parser (shared by public `frenetic-warden-agent` and backend).

STRICT ISOLATION: Must ONLY import from Python's standard library (zero `warden_platform.db`,
`api`, `engine`, `broker`, `worker`, or `settings` imports).
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

_SUSPICIOUS_SHELL_OR_NET_BINS: frozenset[str] = frozenset(
    {
        "sh",
        "dash",
        "bash",
        "zsh",
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "ssh",
        "scp",
        "nmap",
    }
)
_APPROVED_PLATFORM_BINS: frozenset[str] = frozenset(
    {
        "python",
        "python3",
        "warden-api",
        "warden-worker",
        "warden-posture-agent",
        "warden-ebpf-bridge",
        "warden-pg-posture-agent",
        "uvicorn",
        "git",
        "git-remote-https",
        "gitleaks",
        "zizmor",
        "trivy",
        "bandit",
        "kubectl",
    }
)
_PYTHON_VERSIONED_RE = re.compile(r"^python3(?:\.\d+)*$")
_BENIGN_WORKER_SHELL_SYNTAX_ARGS_RE = re.compile(
    r"^-n\s+/tmp/warden-rem-[A-Za-z0-9_.-]+/repo/[A-Za-z0-9_./-]+\.sh$"
)


def _is_benign_worker_shell_syntax_check(
    *, ns: str, pod_name: str, base: str, parent_bin: str, args: str
) -> bool:
    """Allowlist parse-only `sh -n` / `bash -n` syntax checks run by `warden-worker` on temp patches."""
    if ns != "warden-platform" or not pod_name.startswith("warden-worker-"):
        return False
    if base not in {"sh", "bash"}:
        return False
    parent_base = Path(parent_bin).name.lower() if parent_bin else ""
    if parent_base != "warden-worker":
        return False
    cleaned_args = " ".join(args.strip().split())
    if not cleaned_args or ".." in cleaned_args:
        return False
    return bool(_BENIGN_WORKER_SHELL_SYNTAX_ARGS_RE.fullmatch(cleaned_args))

_SENSITIVE_PATH_PREFIXES: tuple[str, ...] = (
    "/var/run/secrets/kubernetes.io/",
    "/run/secrets/kubernetes.io/",
    "/proc/1/environ",
)

_SYSTEM_NAMESPACES: frozenset[str] = frozenset(
    {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "warden-security",
    }
)


def is_approved_platform_bin(base: str) -> bool:
    return base in _APPROVED_PLATFORM_BINS or bool(_PYTHON_VERSIONED_RE.match(base))


def parse_tetragon_event_raw(
    raw: dict[str, Any],
    *,
    watch_namespaces: set[str] | None = None,
    sandbox_namespaces: set[str] | None = None,
) -> dict[str, Any] | None:
    """Normalize a raw Cilium Tetragon JSON event (or generic sensor alert) into a plain dict.

    Severity is returned as an uppercase string (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`).
    Returns `None` for benign/noise events or `{"kind": "heartbeat", ...}` for sensor heartbeats.
    """
    if raw.get("event_type") == "heartbeat" or raw.get("kind") == "heartbeat":
        return {
            "kind": "heartbeat",
            "node_name": str(raw.get("node_name") or ""),
            "sensor_version": str(raw.get("sensor_version") or ""),
            "enforcement_mode": str(raw.get("enforcement_mode") or "audit"),
            "policies_loaded": list(raw.get("policies_loaded") or []),
        }

    sbx_ns = {s.strip() for s in (sandbox_namespaces or {"warden-sandbox"}) if s.strip()}

    def _is_watched_app_ns(ns: str) -> bool:
        if not ns or ns in _SYSTEM_NAMESPACES or ns in sbx_ns:
            return False
        if watch_namespaces:
            return ns in watch_namespaces
        return True

    # 1. Tetragon `process_exec` event
    if isinstance(raw.get("process_exec"), dict):
        pe = raw["process_exec"]
        proc = pe.get("process") or {}
        parent = pe.get("parent") or {}
        pod = proc.get("pod") or {}
        ns = str(pod.get("namespace") or "")
        pod_name = str(pod.get("name") or "")
        binary = str(proc.get("binary") or "")
        base = Path(binary).name.lower() if binary else ""
        args = str(proc.get("arguments") or "")
        parent_bin = str(parent.get("binary") or "")
        action = str(pe.get("action") or raw.get("action") or "")

        if _is_watched_app_ns(ns) and base in _SUSPICIOUS_SHELL_OR_NET_BINS:
            if _is_benign_worker_shell_syntax_check(
                ns=ns,
                pod_name=pod_name,
                base=base,
                parent_bin=parent_bin,
                args=args,
            ):
                return None
            return {
                "kind": "alert",
                "rule_id": "ebpf-unexpected-exec",
                "severity": "HIGH",
                "title": f"Unexpected `{base}` execution inside {ns}/{pod_name}",
                "summary": (
                    f"Tetragon eBPF detected unexpected process `{binary}` (parent `{parent_bin or 'unknown'}`) "
                    f"inside workload pod `{ns}/{pod_name}`."
                    + (f" Kernel action: {action}." if action else "")
                ),
                "fingerprint_suffix": f"ebpf-exec:{ns}:{pod_name}:{base}",
                "recommended_containment": "quarantine_alert_only",
                "manifest_path": "",
                "evidence": {
                    "namespace": ns,
                    "pod": pod_name,
                    "node": str(raw.get("node_name") or ""),
                    "binary": binary,
                    "arguments": args[:300],
                    "parent_binary": parent_bin,
                    "container_image": str((pod.get("container") or {}).get("image", {}).get("name") or ""),
                    "tetragon_action": action,
                },
            }
        return None

    # 2. Tetragon `process_kprobe` event (sensitive file read / unexpected tcp_connect / Sigkill)
    if isinstance(raw.get("process_kprobe"), dict):
        pk = raw["process_kprobe"]
        proc = pk.get("process") or {}
        pod = proc.get("pod") or {}
        ns = str(pod.get("namespace") or "")
        pod_name = str(pod.get("name") or "")
        binary = str(proc.get("binary") or "")
        base = Path(binary).name.lower() if binary else ""
        func = str(pk.get("function_name") or "")
        policy_name = str(pk.get("policy_name") or "")
        action = str(pk.get("action") or "")
        args_list = pk.get("args") or []

        file_path = ""
        dest_ip = ""
        dest_port = 0
        for arg in args_list:
            if not isinstance(arg, dict):
                continue
            if isinstance(arg.get("file_arg"), dict):
                file_path = str(arg["file_arg"].get("path") or "")
            if isinstance(arg.get("string_arg"), str) and not file_path:
                file_path = arg["string_arg"]
            if isinstance(arg.get("sock_arg"), dict):
                sa = arg["sock_arg"]
                dest_ip = str(sa.get("daddr") or "")
                dest_port = int(sa.get("dport") or 0)

        if "tcp_connect" in func or policy_name in {
            "warden-sandbox-egress-attempt",
            "warden-metadata-ssrf-enforce",
            "warden-sandbox-egress-enforce",
        }:
            pod_labels = pod.get("pod_labels") if isinstance(pod.get("pod_labels"), dict) else {}
            job_label = str(pod_labels.get("warden.freneticsecurity.com/job-id") or "")
            net_label = str(pod_labels.get("warden.freneticsecurity.com/network") or "")

            if job_label.startswith("canary-") or pod_name.startswith("warden-sbx-canary-"):
                return None

            is_metadata = dest_ip.startswith("169.254.")
            is_private_or_cgnat = False
            if dest_ip:
                try:
                    ip_obj = ipaddress.ip_address(dest_ip)
                    is_private_or_cgnat = bool(
                        ip_obj.is_private
                        or ip_obj.is_link_local
                        or ip_obj.is_loopback
                        or ip_obj in ipaddress.ip_network("100.64.0.0/10")
                    )
                except ValueError:
                    pass

            should_alert = False
            in_sandbox = ns in sbx_ns
            if is_metadata:
                should_alert = True
            elif in_sandbox:
                if net_label == "stage-a-registry" or pod_name.startswith("warden-stage-a-"):
                    should_alert = is_private_or_cgnat or dest_port not in {53, 443}
                else:
                    should_alert = True

            if should_alert:
                enforced_note = f" Kernel action: {action}." if action else ""
                return {
                    "kind": "alert",
                    "rule_id": (
                        "ebpf-metadata-ssrf-attempt"
                        if is_metadata and not in_sandbox
                        else "ebpf-sandbox-egress-attempt"
                    ),
                    "severity": "CRITICAL",
                    "title": (
                        f"Pod {ns}/{pod_name} attempted cloud metadata TCP connect to {dest_ip}:{dest_port}"
                        if is_metadata and not in_sandbox
                        else f"Sandbox pod {pod_name} attempted forbidden TCP connect to {dest_ip}:{dest_port}"
                    ),
                    "summary": (
                        f"Tetragon kernel probe (`{func}`) caught `{binary}` in `{ns}/{pod_name}` attempting "
                        f"TCP connection to `{dest_ip}:{dest_port}`.{enforced_note}"
                    ),
                    "fingerprint_suffix": f"ebpf-egress:{ns}:{dest_ip}:{dest_port}",
                    "recommended_containment": "pause_sandbox" if in_sandbox else "enable_rollout_kill_switch",
                    "manifest_path": "",
                    "evidence": {
                        "namespace": ns,
                        "pod": pod_name,
                        "node": str(raw.get("node_name") or ""),
                        "binary": binary,
                        "function": func,
                        "dest_ip": dest_ip,
                        "dest_port": dest_port,
                        "policy_name": policy_name,
                        "tetragon_action": action,
                        "kernel_enforced": action.lower() in {"sigkill", "override", "kprobe_action_sigkill"},
                    },
                }

        if (
            any(file_path.startswith(pfx) for pfx in _SENSITIVE_PATH_PREFIXES)
            and not is_approved_platform_bin(base)
            and ns not in _SYSTEM_NAMESPACES
            and (not watch_namespaces or not ns or ns in watch_namespaces or ns in sbx_ns)
        ):
            fp_low = file_path.lower()
            is_non_secret_sa_meta = fp_low.endswith(("/ca.crt", "/namespace"))
            read_sev = "MEDIUM" if is_non_secret_sa_meta else "CRITICAL"
            rec_action = "quarantine_alert_only" if is_non_secret_sa_meta else (
                "pause_sandbox" if ns in sbx_ns else "quarantine_alert_only"
            )
            return {
                "kind": "alert",
                "rule_id": "ebpf-sensitive-file-read",
                "severity": read_sev,
                "title": f"Unauthorized read of {file_path} by `{base}` in {ns}/{pod_name}",
                "summary": (
                    f"Tetragon kernel probe (`{func}`) detected non-approved binary `{binary}` reading "
                    f"sensitive secret/token path `{file_path}` in `{ns}/{pod_name}`."
                ),
                "fingerprint_suffix": f"ebpf-secret-read:{ns}:{pod_name}:{base}",
                "recommended_containment": rec_action,
                "manifest_path": "",
                "evidence": {
                    "namespace": ns,
                    "pod": pod_name,
                    "node": str(raw.get("node_name") or ""),
                    "binary": binary,
                    "file_path": file_path,
                    "policy_name": policy_name,
                    "tetragon_action": action,
                },
            }

        if action.lower() in {"sigkill", "override", "kprobe_action_sigkill"}:
            in_sbx_enforce = ns in sbx_ns
            return {
                "kind": "alert",
                "rule_id": "ebpf-kernel-enforcement",
                "severity": "CRITICAL" if in_sbx_enforce else "HIGH",
                "title": f"Tetragon enforced {action} on `{base}` in {ns}/{pod_name}",
                "summary": f"eBPF policy `{policy_name}` blocked `{binary}` via `{action}` inside `{ns}/{pod_name}`.",
                "fingerprint_suffix": f"ebpf-enforce:{ns}:{pod_name}:{policy_name}",
                "recommended_containment": "pause_sandbox" if in_sbx_enforce else "quarantine_alert_only",
                "manifest_path": "",
                "evidence": {
                    "namespace": ns,
                    "pod": pod_name,
                    "binary": binary,
                    "policy_name": policy_name,
                    "tetragon_action": action,
                    "kernel_enforced": True,
                },
            }
        return None

    # 3. Generic normalized runtime alert (for external tenant Falco/custom sensors)
    # Trust boundary (1.1): lower-trust `wsen_` custom alerts NEVER self-escalate to CRITICAL
    # and NEVER dictate `recommended_containment`; operator config + triage decide actions.
    if raw.get("rule_id") and raw.get("title"):
        raw_sev = str(raw.get("severity") or "HIGH").strip().upper()
        if raw_sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
            raw_sev = "HIGH"
        sev = "HIGH" if raw_sev == "CRITICAL" else raw_sev
        ev = dict(raw.get("evidence") or {})
        ev["sensor_generic_alert"] = True
        if raw_sev == "CRITICAL":
            ev["raw_sensor_severity"] = "CRITICAL"
        return {
            "kind": "alert",
            "rule_id": str(raw["rule_id"])[:80],
            "severity": sev,
            "title": str(raw["title"])[:220],
            "summary": str(raw.get("summary") or raw["title"])[:1000],
            "fingerprint_suffix": str(raw.get("fingerprint") or raw["rule_id"])[:120],
            "recommended_containment": "",
            "manifest_path": str(raw.get("manifest_path") or ""),
            "evidence": ev,
        }
    return None
