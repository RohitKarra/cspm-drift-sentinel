"""OpenTelemetry tracing + Prometheus metrics.

Tracing is optional: if the OpenTelemetry SDK is not installed or no OTLP
endpoint is configured, setup_tracing() is a no-op and the service still
runs. Metrics are always available via prometheus_client.
"""

from __future__ import annotations

import logging
import os

from prometheus_client import Counter, Gauge, Histogram

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Prometheus metrics
# ---------------------------------------------------------------------------

SCAN_TOTAL = Counter(
    "cspm_scans_total", "Total CSPM scans run", ["provider", "status"]
)
FINDINGS_TOTAL = Counter(
    "cspm_findings_total",
    "Findings raised by the auditor",
    ["provider", "check_id", "severity"],
)
COMPLIANCE_SCORE = Gauge(
    "cspm_compliance_score",
    "Latest compliance score (0-100) per provider",
    ["provider"],
)
OPEN_FINDINGS = Gauge(
    "cspm_open_findings",
    "Currently open findings",
    ["provider", "severity"],
)
REMEDIATION_TOTAL = Counter(
    "cspm_remediations_total",
    "Remediation attempts",
    ["provider", "check_id", "status"],
)
REMEDIATION_DURATION = Histogram(
    "cspm_remediation_duration_seconds",
    "Time from finding detection to remediation (MTTR)",
    ["provider", "check_id"],
    buckets=(1, 5, 15, 30, 60, 300, 900, 3600),
)
WEBHOOK_DECISIONS = Counter(
    "cspm_webhook_decisions_total",
    "Admission webhook decisions",
    ["decision"],
)


def observe_scan(report) -> None:
    """Record scan-level metrics from a ScanReport."""
    SCAN_TOTAL.labels(provider=report.provider, status="success").inc()
    COMPLIANCE_SCORE.labels(provider=report.provider).set(report.compliance_score)
    for finding in report.findings:
        FINDINGS_TOTAL.labels(
            provider=finding.provider,
            check_id=finding.check_id,
            severity=finding.severity.value,
        ).inc()
    for severity, count in report.findings_by_severity.items():
        OPEN_FINDINGS.labels(provider=report.provider, severity=severity).set(count)


def observe_remediation(provider: str, check_id: str, status: str, mttr: float | None) -> None:
    REMEDIATION_TOTAL.labels(provider=provider, check_id=check_id, status=status).inc()
    if mttr is not None:
        REMEDIATION_DURATION.labels(provider=provider, check_id=check_id).observe(mttr)


def observe_webhook_decision(allowed: bool) -> None:
    WEBHOOK_DECISIONS.labels(decision="allowed" if allowed else "denied").inc()


# ---------------------------------------------------------------------------
# OpenTelemetry tracing (best-effort)
# ---------------------------------------------------------------------------

_TRACING_CONFIGURED = False


def setup_tracing(service_name: str = "cspm-drift-sentinel") -> bool:
    """Configure OTel SDK with an OTLP exporter when an endpoint is set.

    Returns True when tracing is active, False when tracing is disabled
    (no SDK installed, or no endpoint configured) — the caller never fails.
    """
    global _TRACING_CONFIGURED
    if _TRACING_CONFIGURED:
        return True
    endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    if not endpoint:
        logger.info("OTel tracing disabled: OTEL_EXPORTER_OTLP_ENDPOINT not set")
        return False
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider

        provider = TracerProvider(
            resource=Resource.create({"service.name": service_name})
        )
        provider.add_span_processor(
            __import__(
                "opentelemetry.sdk.trace.export", fromlist=["BatchSpanProcessor"]
            ).BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint))
        )
        trace.set_tracer_provider(provider)
        _TRACING_CONFIGURED = True
        logger.info("OTel tracing enabled -> %s", endpoint)
        return True
    except Exception as exc:  # pragma: no cover - environment dependent
        logger.warning("OTel tracing unavailable (%s); continuing without traces", exc)
        return False


def get_tracer(name: str = "cspm-drift-sentinel"):
    """Return a tracer if tracing is active, else a no-op tracer."""
    try:
        from opentelemetry import trace

        return trace.get_tracer(name)
    except Exception:
        import contextlib

        class _NoopTracer:
            @contextlib.contextmanager
            def start_as_current_span(self, *args, **kwargs):
                yield None

        return _NoopTracer()
