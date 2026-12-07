"""Async audit engine: fan out providers -> resources -> checks -> report."""

from __future__ import annotations

import asyncio

from . import checks
from .config import CloudProvider
from .models import CheckResult, Finding, ScanReport, utcnow
from .telemetry import observe_scan


async def audit_provider(provider: CloudProvider) -> ScanReport:
    """Run every check against every resource of one provider."""
    started = utcnow()
    buckets = await provider.list_buckets()
    roles = await provider.list_iam_roles()

    results: list[CheckResult] = []
    for bucket in buckets:
        results.extend(checks.run_bucket_checks(bucket))
    for role in roles:
        results.extend(checks.run_iam_checks(role))

    findings: list[Finding] = [
        checks.finding_from_result(r) for r in results if not r.passed
    ]
    finished = utcnow()
    total = len(results)
    passed = total - len(findings)
    score = round(100.0 * passed / total, 2) if total else 100.0

    report = ScanReport(
        provider=provider.name,
        started_at=started,
        finished_at=finished,
        resources_scanned=len(buckets) + len(roles),
        checks_run=total,
        findings=findings,
        compliance_score=score,
    )
    observe_scan(report)
    return report


async def audit_all(providers: list[CloudProvider]) -> list[ScanReport]:
    """Audit all providers concurrently."""
    return list(await asyncio.gather(*(audit_provider(p) for p in providers)))
