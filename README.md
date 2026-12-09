# Frenetic Warden Shield Agent & App Telemetry SDK

Public, auditable, strictly read-only outbound agents and drop-in application telemetry SDK for **Frenetic Warden** (`https://api.freneticsecurity.com`).

Everything that runs inside your Kubernetes cluster, private VPC, or application process lives in this repository so your security team can inspect every line of code before deploying. All newly connected infrastructure targets default to **`observe`** mode (`auto_contain` is strictly opt-in per target).

## Components

| Module / Entrypoint | What it does | Permissions & Privacy Guarantee |
| --- | --- | --- |
| `warden-posture-agent` ([posture_agent.py](src/warden_platform/shield/posture_agent.py)) | Collects Kubernetes Deployment security contexts (`privileged`, `readOnlyRootFilesystem`, `:latest` tags), NetworkPolicies, CiliumNetworkPolicies, RBAC Roles (distinguishing scoped `resourceNames` `get` from unscoped `secrets` access), and RuntimeClasses, pushing a sanitized snapshot outbound over HTTPS. | Strictly read-only (`get`, `list` only — zero write RBAC, **zero `secrets` access**). Strips `env`, `envFrom`, `secretName`, annotations, and ConfigMap data locally before leaving the cluster. |
| `warden-ebpf-bridge` ([tetragon_bridge.py](src/warden_platform/shield/tetragon_bridge.py) + [ebpf_parser.py](src/warden_platform/shield/ebpf_parser.py)) | Tails local Cilium Tetragon JSON logs, filters high-signal runtime events (unexpected shell execs, cloud metadata SSRF `169.254.169.254`, policy violations) and dead-man's-switch heartbeats, and pushes them outbound to `/v1/infra/events`. | Read-only log tailer running as unprivileged user `1000:1000`. |
| `warden-pg-posture-agent` ([pg_posture_agent.py](src/warden_platform/shield/pg_posture_agent.py)) | Optional in-VPC PostgreSQL catalog check verifying Forced RLS, non-superuser / `NOBYPASSRLS` app roles, TLS (`ssl=on`), private IP, and `PUBLIC` schema `CREATE` revocation. | `automountServiceAccountToken: false`, **zero K8s RBAC**, **zero `SELECT` on user data tables** (queries only `pg_roles`, `pg_class`, `pg_namespace`, `information_schema.columns`). Your DB DSN stays in a local Kubernetes Secret inside your VPC. |
| `WardenShieldASGIMiddleware` ([app_middleware.py](src/warden_platform/shield/app_middleware.py)) | Drop-in FastAPI / Starlette middleware reporting `401`/`403` auth bursts, `429` rate-limit floods, and `404` UUID/ID enumeration spikes to Warden's sliding-window detector and AI incident triage pipeline. | Never reads or sends request bodies, cookies, authorization headers, or query parameters. |

## Container Image

Published publicly from this repository with multi-arch manifests (`linux/amd64` and `linux/arm64`) and GitHub SLSA build provenance attestations:

```bash
ghcr.io/teempai/frenetic-warden-agent:v0.3.1
```

Deploy to any Kubernetes cluster (UKS, EKS, GKE, AKS, or bare-metal) with 1 command via the [Frenetic Warden CLI](https://github.com/teempai/frenetic-warden-cli):

```bash
# Connect Kubernetes posture monitoring (optionally link a Git repo + manifest for Git-vs-Live drift & IaC PRs)
warden infra connect-k8s my-cluster --repo owner/repo --manifest-path k8s/platform.yaml --yaml | kubectl apply -f -

# Optional: connect in-VPC PostgreSQL catalog posture check
warden infra connect-pg-agent prod-pg --yaml | kubectl apply -f -
```

## Customer App Telemetry SDK (FastAPI / Starlette)

Install directly from this public repository:

```bash
pip install git+https://github.com/teempai/frenetic-warden-agent.git
# or with uv:
uv add git+https://github.com/teempai/frenetic-warden-agent.git
```

Wire the drop-in middleware into your FastAPI or Starlette app:

```python
import os
from fastapi import FastAPI
from warden_platform.shield.app_middleware import WardenShieldASGIMiddleware

app = FastAPI()
app.add_middleware(
    WardenShieldASGIMiddleware,
    sensor_token=os.environ.get("WARDEN_SENSOR_TOKEN", ""),
    api_base_url="https://api.freneticsecurity.com",
)
```

For Express, Go, or curl webhook snippets, run:

```bash
warden infra app-sdk warden-app-telemetry --framework express
```

## How Events Are Triaged & Handled

1. **Untrusted runtime payloads stay isolated:** Incoming posture, eBPF, and app telemetry payloads are framed inside strict `<untrusted_runtime_telemetry>` boundaries during async EU-ZDR LLM triage so attacker-controlled process args or headers cannot downgrade critical alerts.
2. **Cross-signal correlation & Git-vs-Live awareness:** Related signals on the same pod or actor are correlated automatically, and posture findings are checked against your linked Git manifest so out-of-band live drift (`LIVE_DRIFT_ONLY`) routes to live reconciliation instead of noisy duplicate PRs.
3. **Strict containment scoping:** Customer targets default to `observe`. Even when opted into `auto_contain`, customer workload incidents trigger scoped escalation (`quarantine_alert_only`) rather than disrupting Warden's own control plane or unrelated workspaces.
