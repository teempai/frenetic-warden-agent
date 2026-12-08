# Frenetic Warden Shield Agent & App Telemetry SDK

Public, auditable, strictly read-only outbound agents and drop-in application telemetry SDK for **Frenetic Warden** (`https://api.freneticsecurity.com`).

Everything that runs inside your Kubernetes cluster, private VPC, or application process lives in this repository so your security team can inspect every line of code before deploying.

## Components

| Module / Entrypoint | What it does | Permissions & Privacy Guarantee |
| --- | --- | --- |
| `warden-posture-agent` ([posture_agent.py](src/warden_platform/shield/posture_agent.py)) | Collects Kubernetes Deployment security contexts, NetworkPolicies, CiliumNetworkPolicies, RBAC Roles, and RuntimeClasses and pushes a sanitized snapshot outbound over HTTPS. | Strictly read-only (`get`, `list` only — zero write RBAC, **zero `secrets` access**). Strips `env`, `envFrom`, `secretName`, annotations, and ConfigMap data before leaving the cluster. |
| `warden-ebpf-bridge` ([tetragon_bridge.py](src/warden_platform/shield/tetragon_bridge.py) + [ebpf_parser.py](src/warden_platform/shield/ebpf_parser.py)) | Tails local Cilium Tetragon JSON logs, filters high-signal runtime events and heartbeats, and pushes them outbound to `/v1/infra/events`. | Read-only log tailer running as unprivileged user `1000:1000`. |
| `warden-pg-posture-agent` ([pg_posture_agent.py](src/warden_platform/shield/pg_posture_agent.py)) | Optional in-VPC PostgreSQL catalog check verifying Forced RLS, non-superuser / `NOBYPASSRLS` app roles, TLS (`ssl=on`), private IP, and `PUBLIC` schema `CREATE` revocation. | `automountServiceAccountToken: false`, **zero K8s RBAC**, **zero `SELECT` on user data tables** (queries only `pg_roles`, `pg_class`, `pg_namespace`, `information_schema.columns`). Your DB DSN stays in a local Kubernetes Secret inside your VPC. |
| `WardenShieldASGIMiddleware` ([app_middleware.py](src/warden_platform/shield/app_middleware.py)) | Drop-in FastAPI / Starlette middleware reporting `401`/`403` auth bursts, `429` rate-limit floods, and `404` UUID/ID enumeration spikes. | Never reads or sends request bodies, cookies, authorization headers, or query parameters. |

## Container Image

Published publicly with GitHub build provenance attestations (`linux/amd64` and `linux/arm64`):

```bash
ghcr.io/teempai/frenetic-warden-agent:v0.3.0
```

Deploy to any Kubernetes cluster (UKS, EKS, GKE, AKS, or bare-metal) with 1 command via the [Frenetic Warden CLI](https://github.com/teempai/frenetic-warden-cli):

```bash
warden infra connect-k8s my-cluster --yaml | kubectl apply -f -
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
