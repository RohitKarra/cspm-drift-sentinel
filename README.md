# cspm-drift-sentinel

[![CI](https://github.com/RohitKarra/cspm-drift-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/RohitKarra/cspm-drift-sentinel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/RohitKarra/cspm-drift-sentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/RohitKarra/cspm-drift-sentinel/actions/workflows/codeql.yml)
[![Security Scan](https://github.com/RohitKarra/cspm-drift-sentinel/actions/workflows/security-scan.yml/badge.svg)](https://github.com/RohitKarra/cspm-drift-sentinel/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

Real-time **Cloud Security Posture Management (CSPM)** and **self-healing drift remediation** across multi-cloud storage, IAM, and Kubernetes workloads.

> **Mock-first & zero-credential quickstart:** Run the complete audit, admission webhook, and dry-run remediation loop locally with zero cloud accounts. Switch to live AWS (`boto3`) and GCP (`google-cloud-storage`) control planes with `CSPM_PROVIDER=aws|gcp|all`.

---

## Table of Contents

- [Why cspm-drift-sentinel?](#why-cspm-drift-sentinel)
- [Architecture](#architecture)
- [Quickstart (Local, No Credentials)](#quickstart-local-no-credentials)
- [REST API Reference](#rest-api-reference)
- [CIS-Style Security Checks](#cis-style-security-checks)
- [Kubernetes Validating Admission Webhook](#kubernetes-validating-admission-webhook)
- [Self-Healing Remediation Loop](#self-healing-remediation-loop)
- [Observability & Alerting](#observability--alerting)
- [Reference Benchmarks](#reference-benchmarks)
- [Running with Docker & kind](#running-with-docker--kind)
- [Connecting Live AWS & GCP Accounts](#connecting-live-aws--gcp-accounts)
- [CI/CD & Security Automation](#cicd--security-automation)
- [Roadmap & Contributing](#roadmap--contributing)
- [Security & License](#security--license)

---

## Why cspm-drift-sentinel?

Cloud drift is silent and fast. A console change disables S3 versioning, exposes a bucket publicly, or attaches a wildcard IAM policy — and Terraform in Git no longer matches live infrastructure. Traditional CSPM dashboards report issues hours later.

`cspm-drift-sentinel` closes the loop across three layers:

1. **Detect** — An async FastAPI auditor interrogates AWS/GCP control planes against CIS Benchmark v1.5 style rules (bucket versioning, customer-managed KMS encryption + rotation, public-access blocks, wildcard IAM).
2. **Prevent** — A Kubernetes Validating Admission Webhook rejects non-compliant pods *before* scheduling (`:latest` tags, root containers, privileged specs, host namespaces, missing resource limits).
3. **Heal** — A dry-run-safe remediation engine synthesizes a draft GitHub PR containing the Terraform patch and queues a Flux/Argo CD sync so state reconciles back through GitOps.

---

## Architecture

```mermaid
flowchart LR
    subgraph Cloud["Cloud Control Planes"]
        AWS["AWS S3 / IAM\n(boto3)"]
        GCP["GCP GCS / IAM\n(google-cloud)"]
        MOCK["Mock Providers\n(zero credentials)"]
    end

    subgraph Sentinel["cspm-drift-sentinel"]
        API["FastAPI Auditor\nPOST /scan · GET /findings"]
        CHECKS["CIS Checks\nSTORAGE-01..04 · IAM-01"]
        STORE["Finding Store\n+ Compliance Score"]
        REM["Remediation Engine\n(dry-run default)"]
    end

    subgraph K8s["Kubernetes"]
        WH["Validating Webhook\n/validate"]
        DEP["Deployments / Pods"]
    end

    subgraph GitOps["GitOps"]
        PR["Draft Terraform Fix PR\nGitHub API"]
        SYNC["Flux / Argo CD Sync"]
    end

    subgraph Obs["Observability"]
        PROM["Prometheus /metrics"]
        GRAF["Grafana Dashboard"]
        OTEL["OpenTelemetry Traces"]
    end

    AWS --> API
    GCP --> API
    MOCK --> API
    API --> CHECKS --> STORE --> REM
    REM --> PR
    REM --> SYNC
    DEP -- "AdmissionReview" --> WH
    WH -- "Allow / Deny" --> DEP
    API --> PROM --> GRAF
    API --> OTEL
```

---

## Quickstart (Local, No Credentials)

```bash
git clone https://github.com/RohitKarra/cspm-drift-sentinel.git
cd cspm-drift-sentinel
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pip install -e .
cp .env.example .env

# Start FastAPI auditor (:8000) — or run `bash scripts/run_local.sh` for API + webhook (:8443)
uvicorn cspm.app.main:app --port 8000
```

Exercise the full detect → inspect → remediate loop:

```bash
curl -s -X POST localhost:8000/scan | python -m json.tool
curl -s localhost:8000/compliance | python -m json.tool
curl -s localhost:8000/findings?severity=critical | python -m json.tool
```

Seeded mock fixtures intentionally mix compliant and drifted resources, producing **8 findings (3 critical, 5 high)** — AWS compliance **64.29%**, GCP **66.67%**.

---

## REST API Reference

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Service metadata and endpoint directory |
| `/health`, `/ready` | `GET` | Liveness and readiness probes |
| `/scan?provider=aws\|gcp\|all` | `POST` | Run an audit and update finding store |
| `/findings?severity=&provider=&status=` | `GET` | Filter findings by severity, cloud, or status |
| `/findings/{id}` | `GET` | Fetch one finding by deterministic ID |
| `/compliance` | `GET` | Per-provider compliance score & open finding counts |
| `/remediate/{id}?dry_run=true` | `POST` | Generate Terraform PR + GitOps sync payloads (dry-run default) |
| `/metrics` | `GET` | Prometheus scrape endpoint |
| `/providers` | `GET` | Active provider configuration |

---

## CIS-Style Security Checks

| Check ID | Policy Verified | Severity |
| --- | --- | --- |
| `CSPM-STORAGE-01` | Bucket versioning enabled (AWS S3 & GCP GCS) | High |
| `CSPM-STORAGE-02` | Default encryption uses a **customer-managed** KMS key (CMK) | High |
| `CSPM-STORAGE-03` | KMS key rotation enabled on active CMKs | Medium |
| `CSPM-STORAGE-04` | Public access blocked & no public ACL (`allUsers`/`AllUsers`) | Critical |
| `CSPM-IAM-01` | No wildcard IAM statements (`Action: *` on `Resource: *`) | Critical |

Every finding receives a deterministic ID (`fnd-<sha12 of check:provider:resource>`) so re-scans are idempotent: regressions re-open cleanly and resolved drift auto-closes.

---

## Kubernetes Validating Admission Webhook

Pure admission policy handler in `src/cspm/webhook/handler.py`:

| Rule | Denies Workload When |
| --- | --- |
| `W1` | Container image uses `:latest`, is untagged, or is not digest-pinned |
| `W2` | Container may run as root (`runAsNonRoot` unset or `runAsUser: 0`) |
| `W3` | Privileged container or `allowPrivilegeEscalation` is not `false` |
| `W4` | `hostNetwork`, `hostPID`, or `hostIPC` enabled |
| `W5` | CPU or memory limits omitted |

Manifests live in `webhook/manifests/`. Generate local TLS certs via `scripts/generate-webhook-certs.sh` (or use `cert-manager` in production).

---

## Self-Healing Remediation Loop

`POST /remediate/{finding_id}` defaults to `dry_run=true` (proven via unit tests never to trigger outbound network calls):

1. Builds a step-by-step remediation plan (`detect → patch → draft PR → GitOps sync → re-scan`).
2. Synthesizes a GitHub Draft PR payload with the Terraform fix and labels (`cspm`, `drift-remediation`, `automated`).
3. Emits a Flux/Argo CD reconciliation trigger payload.

Live PR creation requires `CSPM_REMEDIATION_DRY_RUN=false` and `GITHUB_TOKEN`, failing safe when credentials are absent.

---

## Observability & Alerting

- **Prometheus (`/metrics`):** `cspm_scans_total`, `cspm_findings_total`, `cspm_compliance_score`, `cspm_open_findings`, `cspm_remediations_total`, `cspm_remediation_duration_seconds`, and `cspm_webhook_decisions_total`.
- **Grafana:** Ready-to-import dashboard in `observability/grafana-dashboard.json`.
- **Alert Rules:** `observability/alerts.yml` (compliance < 90%, open critical findings, MTTR p95 > 15m, webhook deny spikes).
- **OpenTelemetry:** Exports OTLP traces when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured; safely no-ops otherwise.

---

## Reference Benchmarks

Reproduce locally with `python scripts/smoke_benchmark.py` (Python 3.12, mock providers, FastAPI TestClient):

| Operation | Result |
| --- | --- |
| Full scan across AWS + GCP fixtures (8 resources, 23 checks) | mean **7.25 ms**, p50 3.16 ms, p95 18.08 ms (n=20) |
| Webhook admission decision (pure handler) | mean **~30–60 µs** (n=1,000) |
| Dry-run remediation payload synthesis | **~2.1 ms** |
| Test suite (`pytest -v`) | **41 tests passing (~0.4s)** |

Live AWS/GCP scans fan out concurrently with `asyncio.gather` and offload synchronous SDK calls to worker threads so the FastAPI event loop stays responsive.

---

## Running with Docker & kind

```bash
# Full local stack: API (:8000), webhook, OTel collector, Prometheus (:9090), Grafana (:3000)
docker compose up --build

# End-to-end Kubernetes admission webhook smoke test (requires kind + kubectl)
bash scripts/kind-smoke-test.sh
```

The kind smoke test applies `examples/denied-deployment.yaml` (verifying denial) and `examples/allowed-deployment.yaml` (verifying admission).

---

## Connecting Live AWS & GCP Accounts

```bash
# AWS (standard boto3 credential chain / IAM role)
CSPM_PROVIDER=aws AWS_REGION=us-east-1 uvicorn cspm.app.main:app --port 8000

# GCP (Application Default Credentials / service account)
CSPM_PROVIDER=gcp GOOGLE_APPLICATION_CREDENTIALS=/path/to/sa.json GCP_PROJECT_ID=my-project \
  uvicorn cspm.app.main:app --port 8000
```

---

## CI/CD & Security Automation

Every push and pull request runs:
- **CI (`.github/workflows/ci.yml`):** Python 3.11 & 3.12 test matrix, `ruff` lint, YAML/JSON schema validation, Docker image build & live `/health` + `/scan` container smoke test.
- **CodeQL (`.github/workflows/codeql.yml`):** Static analysis for Python & GitHub Actions.
- **Security Scan (`.github/workflows/security-scan.yml`):** Trivy filesystem/Dockerfile/Kubernetes scan (SARIF upload), Gitleaks secret detection, and PR Dependency Review.
- **PR Review & Hygiene (`.github/workflows/pr-review.yml`):** Conventional Commit PR title validation, automatic path-based labeling, and PR change-size review summary.
- **Dependabot (`.github/dependabot.yml`):** Weekly automated updates for pip, Docker, and GitHub Actions.

---

## Roadmap & Contributing

We welcome contributions of all sizes! Browse [open issues](https://github.com/RohitKarra/cspm-drift-sentinel/issues) and [`good first issue`](https://github.com/RohitKarra/cspm-drift-sentinel/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) items to get started, including:
- Persistent finding storage backend (SQLite / PostgreSQL)
- Additional CIS checks (S3 access logging, CloudTrail, IMDSv2)
- Azure Storage & RBAC provider support
- Helm chart packaging for the auditor + admission webhook

Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

---

## Security & License

- **Security:** See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.
- **License:** MIT — see [LICENSE](LICENSE).
