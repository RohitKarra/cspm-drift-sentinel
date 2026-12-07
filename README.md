# cspm-drift-sentinel

Real-time Cloud Security Posture Management (CSPM) and self-healing drift
remediation across multi-cloud storage, IAM, and Kubernetes workloads.

> **Status:** v0.1.0 — mock-first, runnable with zero cloud credentials.
> Live AWS (boto3) and GCP (google-cloud-storage) providers are built in and
> selected with `CSPM_PROVIDER=aws|gcp|all`.

## The problem

Cloud drift is silent and fast. Someone flips an S3 bucket public in the
console, disables versioning "temporarily", or attaches a wildcard IAM policy
— and the Terraform state in Git no longer matches reality. Traditional CSPM
tools *report* this hours later in a dashboard nobody watches. By then the
bucket has been scraped.

`cspm-drift-sentinel` closes the loop in three places:

1. **Detect** — an async FastAPI auditor continuously interrogates AWS/GCP
   control planes against CIS-style checks (bucket versioning, customer-managed
   KMS encryption + key rotation, public-access blocks, wildcard IAM).
2. **Prevent** — a Kubernetes Validating Admission Webhook blocks
   non-compliant workloads *before* they run (`:latest` images, root
   containers, privileged pods, missing resource limits).
3. **Heal** — a remediation engine turns each finding into a draft GitHub PR
   with a Terraform fix and triggers a GitOps sync (Flux/Argo CD), so live
   state is reconciled back to Git. Dry-run is the default; nothing is ever
   pushed or applied without a human merge.

## Architecture

```mermaid
flowchart LR
    subgraph Cloud["Cloud control planes"]
        AWS["AWS S3 / IAM\n(boto3)"]
        GCP["GCP GCS / IAM\n(google-cloud)"]
        MOCK["Mock providers\n(no credentials)"]
    end

    subgraph Sentinel["cspm-drift-sentinel"]
        API["FastAPI auditor\nPOST /scan · GET /findings"]
        CHECKS["CIS-style checks\nSTORAGE-01..04 · IAM-01"]
        STORE["Finding store\n+ compliance score"]
        REM["Remediation engine\n(dry-run safe)"]
    end

    subgraph K8s["Kubernetes"]
        WH["Validating webhook\n/validate"]
        DEP["Deployments / Pods"]
    end

    subgraph GitOps["GitOps"]
        PR["Draft PR (Terraform fix)\nGitHub API"]
        SYNC["Flux / Argo CD sync"]
    end

    subgraph Obs["Observability"]
        PROM["Prometheus /metrics"]
        GRAF["Grafana dashboard"]
        OTEL["OpenTelemetry traces"]
    end

    AWS --> API
    GCP --> API
    MOCK --> API
    API --> CHECKS --> STORE --> REM
    REM --> PR
    REM --> SYNC
    DEP -- "admission review" --> WH
    WH -- "allow / deny" --> DEP
    API --> PROM --> GRAF
    API --> OTEL
```

## Quickstart (no Docker, no credentials)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/pip install -e .
cp .env.example .env        # defaults already run mock-first
.venv/bin/uvicorn cspm.app.main:app --port 8000
# or: bash scripts/run_local.sh   (starts API on :8000 + webhook on :8443)

curl -s -X POST localhost:8000/scan | python -m json.tool
curl -s localhost:8000/compliance | python -m json.tool
curl -s localhost:8000/findings?severity=critical | python -m json.tool
```

The seeded mock fixtures deliberately mix compliant and drifted resources, so
the first scan already demonstrates the full loop: **8 findings, 3 critical,
5 high** — AWS compliance **64.29%**, GCP **66.67%**.

## API

| Endpoint | Method | Description |
|---|---|---|
| `/` | GET | Service info + endpoint list |
| `/health`, `/ready` | GET | Liveness / readiness |
| `/scan?provider=aws\|gcp\|all` | POST | Run an audit now, store findings |
| `/findings?severity=&provider=&status=` | GET | List findings (filtered) |
| `/findings/{id}` | GET | One finding |
| `/compliance` | GET | Per-provider score + open findings |
| `/remediate/{id}?dry_run=true` | POST | Build PR + GitOps payloads (dry-run default) |
| `/metrics` | GET | Prometheus metrics |
| `/providers` | GET | Configured providers |

## Checks (CIS Benchmark v1.5 style)

| Check | What it verifies | Severity |
|---|---|---|
| `CSPM-STORAGE-01` | Bucket versioning enabled (S3 + GCS) | High |
| `CSPM-STORAGE-02` | Default encryption uses a **customer-managed** KMS key (SSE-S3 / Google-managed does not count) | High |
| `CSPM-STORAGE-03` | KMS key rotation enabled (not applicable without a CMK — reported as pass, no double-count) | Medium |
| `CSPM-STORAGE-04` | Public access blocked and no public ACL (`allUsers`/`AllUsers`) | Critical |
| `CSPM-IAM-01` | No wildcard IAM actions (`Action: *` on `Resource: *`) | Critical |

Findings get stable deterministic IDs (`fnd-<sha12 of check:provider:resource>`)
so re-scans are idempotent. A finding that re-appears after remediation is
re-opened; a finding absent from a fresh scan auto-resolves.

## Admission webhook

Policies enforced at deploy time (`src/cspm/webhook/handler.py`):

| Rule | Deny when… |
|---|---|
| W1 | Container image is `:latest`, untagged, or not digest-pinned |
| W2 | Container may run as root (`runAsNonRoot` unset / `runAsUser: 0`) |
| W3 | Privileged container or `allowPrivilegeEscalation` not `false` |
| W4 | `hostNetwork` / `hostPID` / `hostIPC` |
| W5 | CPU or memory limits missing |

The handler is a pure function over the `AdmissionReview` dict — unit-tested
without a cluster. Manifests live in `webhook/manifests/`; generate TLS certs
with `scripts/generate-webhook-certs.sh` (or cert-manager in production) and
deploy with `kubectl apply -f webhook/manifests/`.

## Remediation

`POST /remediate/{finding_id}` (dry-run by default):

1. Builds a remediation plan (detect → fix → PR → GitOps sync → re-scan).
2. Builds the exact GitHub draft-PR payload — Terraform patch included in
   the body, `draft: true`, labelled `cspm` / `drift-remediation` / `automated`.
3. Builds the Flux/Argo CD sync-trigger payload.

Dry-run **never makes a network call** (proven by a test with a MockTransport
that explodes on any request). Live mode requires `CSPM_REMEDIATION_DRY_RUN=false`
plus `GITHUB_TOKEN`, and fails safe without a token.

## Observability

- **Prometheus** (`/metrics`): `cspm_scans_total`, `cspm_findings_total`,
  `cspm_compliance_score`, `cspm_open_findings`, `cspm_remediations_total`,
  `cspm_remediation_duration_seconds` (MTTR histogram), `cspm_webhook_decisions_total`.
- **Grafana**: `observability/grafana-dashboard.json` — compliance score gauge,
  open findings by severity, remediation MTTR p50/p95, webhook decisions.
- **Alerts**: `observability/alerts.yml` — score < 90%, any critical finding
  open, p95 MTTR > 15 min, webhook deny-rate spike.
- **OpenTelemetry**: traces exported to OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT`
  is set; otherwise tracing is a no-op and the service still runs.

## Benchmarks

Measured on this VM (Python 3.12, mock providers, via `scripts/smoke_benchmark.py`,
FastAPI TestClient — no network, no Docker):

| Operation | Result |
|---|---|
| Full scan, both providers (8 resources, 23 checks) | mean **7.25 ms**, p50 3.16 ms, p95 18.08 ms (n=20) |
| Webhook admission decision (pure handler) | mean **~30–60 µs** (n=1000) |
| Dry-run remediation (PR + GitOps payload build) | **~2.1 ms** |
| Seeded-fixture compliance | AWS 64.29% · GCP 66.67% · 8 findings (3 critical, 5 high) |
| Test suite | **41 tests, 0.39 s** |

Live-provider scan latency is dominated by AWS/GCP API round-trips (typically
100–400 ms per bucket for the 4 storage calls) — the auditor fans providers
out concurrently with `asyncio.gather` and runs boto3 calls in threads so the
event loop never blocks.

## Docker / kind (run on your Mac — Docker is installed there)

```bash
# Full stack: API + webhook + OTel collector + Prometheus + Grafana
docker compose up --build
# API: http://localhost:8000 · Prometheus: :9090 · Grafana: :3000 (admin/admin)

# Kubernetes smoke test (kind + kubectl required)
bash scripts/kind-smoke-test.sh
# Proves a non-compliant Deployment is DENIED and a compliant one is admitted.
```

Manual kind steps (what the script does):

```bash
kind create cluster --name cspm-test
docker build -t cspm-drift-sentinel:local .
kind load docker-image cspm-drift-sentinel:local --name cspm-test
bash scripts/generate-webhook-certs.sh
kubectl apply -f webhook/manifests/ -f webhook/manifests/webhook-configuration.rendered.yaml
kubectl -n cspm rollout status deployment/cspm-webhook
kubectl apply -f examples/denied-deployment.yaml   # expect: denied
kubectl apply -f examples/allowed-deployment.yaml  # expect: admitted
```

## Live providers

```bash
# AWS — standard boto3 credential chain (env vars, ~/.aws, IAM role)
CSPM_PROVIDER=aws AWS_REGION=us-east-1 uvicorn cspm.app.main:app --port 8000
# GCP — Application Default Credentials / service-account JSON
CSPM_PROVIDER=gcp GOOGLE_APPLICATION_CREDENTIALS=/path/to/sa.json GCP_PROJECT_ID=my-project \
  uvicorn cspm.app.main:app --port 8000
```

## Project layout

```
src/cspm/
  app/main.py            FastAPI service (/scan, /findings, /compliance, /metrics, /remediate)
  checks.py              CIS-style checks + finding construction
  scanner.py             async audit engine (providers -> resources -> checks)
  store.py               in-memory finding store (swap for Postgres/Redis)
  remediation.py         dry-run-safe PR + GitOps sync engine
  telemetry.py           OTel tracing + Prometheus metrics
  config.py              settings + provider selection (mock-first)
  models.py              Pydantic models (Finding, ScanReport, Bucket, IamRole)
  providers/             mock.py (default) · aws.py (boto3) · gcp.py (google-cloud)
  webhook/               handler.py (pure policy) · server.py (FastAPI /validate)
webhook/manifests/       namespace, deployment, service, ValidatingWebhookConfiguration
observability/           prometheus.yml · alerts.yml · grafana-dashboard.json · otel collector
examples/                allowed / denied Deployments for kind testing
tests/                   41 tests: checks, API, webhook, remediation, integration
.github/workflows/ci.yml pytest (3.11/3.12) + ruff + YAML validation + docker build
```

## Development

```bash
.venv/bin/pytest -v            # 41 tests
.venv/bin/ruff check src tests # lint
.venv/bin/python -m compileall -q src tests
.venv/bin/python scripts/smoke_benchmark.py   # timings above
```

## License

MIT — see [LICENSE](LICENSE).
