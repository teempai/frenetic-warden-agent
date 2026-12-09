# Frenetic Warden Shield Agent, Opt-In Actuator & App SDK

Public, auditable outbound agents (read-only sensors plus optional namespace-scoped Kubernetes containment actuator) and drop-in application telemetry / opt-in edge-blocking SDK for **Frenetic Warden** (`https://api.freneticsecurity.com`).

Everything that runs inside your Kubernetes cluster, private VPC, or application process lives in this repository so your security team can inspect every line of code before deploying. All newly connected infrastructure targets default strictly to **`observe`** mode (`approve` and `auto_contain` are opt-in per target).

## Components

| Module / Entrypoint | What it does | Permissions & Privacy Guarantee |
| --- | --- | --- |
| `warden-posture-agent` ([posture_agent.py](src/warden_platform/shield/posture_agent.py)) | Collects Kubernetes Deployment security contexts (`privileged`, `readOnlyRootFilesystem`, `:latest` tags), NetworkPolicies, CiliumNetworkPolicies, RBAC Roles (distinguishing scoped `resourceNames` `get` from unscoped `secrets` access), and RuntimeClasses, pushing a sanitized snapshot outbound over HTTPS. | Strictly read-only (`get`, `list` only — zero write RBAC, **zero `secrets` access**). Strips `env`, `envFrom`, `secretName`, annotations, and ConfigMap data locally before leaving the cluster. |
| `warden-ebpf-bridge` ([tetragon_bridge.py](src/warden_platform/shield/tetragon_bridge.py) + [ebpf_parser.py](src/warden_platform/shield/ebpf_parser.py)) | Tails local Cilium Tetragon JSON logs, filters high-signal runtime events (unexpected shell execs, cloud metadata SSRF `169.254.169.254`, policy violations) and dead-man's-switch heartbeats, and pushes them outbound to `/v1/infra/events`. | Read-only log tailer running as unprivileged user `1000:1000`. |
| `warden-pg-posture-agent` ([pg_posture_agent.py](src/warden_platform/shield/pg_posture_agent.py)) | Optional in-VPC PostgreSQL catalog check verifying Forced RLS, non-superuser / `NOBYPASSRLS` app roles, TLS (`ssl=on`), private IP, and `PUBLIC` schema `CREATE` revocation. | `automountServiceAccountToken: false`, **zero K8s RBAC**, **zero `SELECT` on user data tables** (queries only `pg_roles`, `pg_class`, `pg_namespace`, `information_schema.columns`). Your DB DSN stays in a local Kubernetes Secret inside your VPC. |
| `warden-shield-actuator` ([shield_actuator.py](src/warden_platform/shield/shield_actuator.py)) | **Strictly opt-in** outbound-polling Kubernetes containment actuator (`GET /v1/infra/actuator/orders` + `POST .../ack`). Executes reversible `k8s_isolate_pod` (quarantine label + deny-all `NetworkPolicy`) and `k8s_rollback_deployment` (ReplicaSet rollback). | Separate `X-Warden-Actuator-Token: wact_...` token and strictly namespace-scoped `Role`/`RoleBinding` only (**zero `ClusterRole`**, **zero `secrets`**, **zero `pods/exec`**). Enforces local `PROTECTED_NAMESPACES`, `WARDEN_ALLOWED_NAMESPACES`, `WARDEN_ALLOWED_ACTIONS`, single-replica availability guard, and hourly circuit breaker. |
| `WardenShieldASGIMiddleware` ([app_middleware.py](src/warden_platform/shield/app_middleware.py)) | Drop-in FastAPI / Starlette middleware reporting `401`/`403` auth bursts, `429` rate-limit floods, and `404` UUID/ID enumeration spikes — plus optional `enable_enforcement=True` edge blocking (`app_block_ip` / `app_block_actor`) synced outbound from `/v1/infra/actuator/edge-rules` with TTL expiry and fail-open availability. | Never reads or sends request bodies, cookies, authorization headers, or query parameters. Edge blocking stays OFF unless explicitly opted in with `enable_enforcement=True` and a `wact_...` actuator token. |

## Container Image

Published publicly from this repository with multi-arch manifests (`linux/amd64` and `linux/arm64`) and GitHub SLSA build provenance attestations:

```bash
ghcr.io/teempai/frenetic-warden-agent:v0.3.2
```

Deploy to any Kubernetes cluster (UKS, EKS, GKE, AKS, or bare-metal) with 1 command via the [Frenetic Warden CLI](https://github.com/teempai/frenetic-warden-cli):

```bash
# Connect read-only Kubernetes posture + eBPF monitoring (defaults to observe mode)
warden infra connect-k8s my-cluster --repo owner/repo --manifest-path k8s/platform.yaml --yaml | kubectl apply -f -

# Optional: deploy opt-in namespace-scoped Kubernetes containment actuator (defaults to approve mode)
warden infra enable-actuator my-cluster --namespaces prod --actions k8s_isolate_pod,k8s_rollback_deployment --yaml | kubectl apply -f -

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
    # Optional active edge blocking (requires `warden infra enable-actuator`):
    enable_enforcement=bool(os.environ.get("WARDEN_ACTUATOR_TOKEN")),
    actuator_token=os.environ.get("WARDEN_ACTUATOR_TOKEN", ""),
)
```

For Express, Go, or curl webhook snippets, run:

```bash
warden infra app-sdk warden-app-telemetry --framework express
```

## How Events Are Triaged & Handled

1. **Untrusted runtime payloads stay isolated:** Incoming posture, eBPF, and app telemetry payloads are framed inside strict `<untrusted_runtime_telemetry>` boundaries during async EU-ZDR LLM triage so attacker-controlled process args or headers cannot downgrade critical alerts.
2. **Cross-signal correlation & Git-vs-Live awareness:** Related signals on the same pod or actor are correlated automatically, and posture findings are checked against your linked Git manifest so out-of-band live drift (`LIVE_DRIFT_ONLY`) routes to live reconciliation instead of noisy duplicate PRs.
3. **Progressive containment ladder (`observe` → `approve` → `auto_contain`):** All targets default to `observe` (zero mutations). Enabling an actuator defaults to `approve` (staging `PENDING_APPROVAL` containment orders in `warden actions` / TUI `6 Actions` for 1-click human approval). `auto_contain` executes autonomously only on confirmed `CRITICAL` threats, bounded by server-side and actuator-local hourly circuit breakers.
