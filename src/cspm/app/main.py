"""FastAPI auditing service — entrypoint: uvicorn cspm.app.main:app."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from .. import __version__
from ..config import Settings, get_providers
from ..models import Finding
from ..remediation import RemediationEngine
from ..scanner import audit_all
from ..store import FindingStore
from ..telemetry import get_tracer, setup_tracing

tracer = get_tracer(__name__)
settings = Settings()
store = FindingStore()
engine = RemediationEngine(settings)


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_tracing()
    yield


app = FastAPI(
    title="cspm-drift-sentinel",
    version=__version__,
    description=(
        "Real-time Cloud Security Posture Management (CSPM) and self-healing "
        "drift remediation across multi-cloud storage, IAM, and Kubernetes."
    ),
    lifespan=lifespan,
)

# Best-effort OTel instrumentation — no-op when the SDK/exporter is absent.
logger = logging.getLogger(__name__)

try:
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    FastAPIInstrumentor.instrument_app(app)
except Exception as exc:  # noqa: BLE001 - instrumentation must never break the API
    logger.warning("FastAPI OTel instrumentation unavailable: %s", exc)


@app.get("/", tags=["meta"])
async def root() -> dict:
    return {
        "service": "cspm-drift-sentinel",
        "version": __version__,
        "provider_mode": settings.provider,
        "remediation_dry_run": settings.remediation_dry_run,
        "endpoints": ["/health", "/scan", "/findings", "/compliance", "/metrics"],
    }


@app.get("/health", tags=["meta"])
async def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/ready", tags=["meta"])
async def ready() -> dict:
    return {"status": "ready", "providers": [p.name for p in get_providers(settings)]}


@app.get("/metrics", tags=["observability"])
async def metrics() -> PlainTextResponse:
    return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/scan", tags=["audit"])
async def scan(provider: str = Query("all", description="aws | gcp | all")):
    """Run a CSPM audit now and store the findings."""
    with tracer.start_as_current_span("scan"):
        providers = get_providers(settings)
        if provider != "all":
            providers = [p for p in providers if p.name == provider]
            if not providers:
                raise HTTPException(status_code=400, detail=f"Unknown provider: {provider}")
        reports = await audit_all(providers)
        for report in reports:
            store.upsert_report(report)
        return {
            "reports": [r.model_dump(mode="json") for r in reports],
            "total_findings": sum(len(r.findings) for r in reports),
        }


@app.get("/findings", tags=["audit"])
async def list_findings(
    severity: str | None = None,
    provider: str | None = None,
    status: str | None = None,
) -> list[Finding]:
    return store.list_findings(severity=severity, provider=provider, status=status)


@app.get("/findings/{finding_id}", tags=["audit"])
async def get_finding(finding_id: str) -> Finding:
    finding = store.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding not found: {finding_id}")
    return finding


@app.get("/compliance", tags=["audit"])
async def compliance() -> dict:
    return store.compliance_summary()


@app.post("/remediate/{finding_id}", tags=["remediation"])
async def remediate(finding_id: str, dry_run: bool | None = None):
    """Remediate one finding. Dry-run (default) builds the PR + GitOps
    payloads without sending anything; pass dry_run=false only with a
    GITHUB_TOKEN configured."""
    finding = store.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding not found: {finding_id}")
    if dry_run is not None:
        engine.settings.remediation_dry_run = dry_run
    result = await engine.remediate(finding)
    if result.status == "remediated":
        store.update(finding)
    return result.model_dump(mode="json")


@app.get("/providers", tags=["meta"])
async def providers() -> dict:
    return {
        "configured": settings.provider,
        "available": [p.name for p in get_providers(settings)],
    }


def run() -> None:  # console-script entrypoint
    import uvicorn

    uvicorn.run("cspm.app.main:app", host="0.0.0.0", port=8000, reload=False)
