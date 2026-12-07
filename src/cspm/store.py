"""In-memory finding store.

The default deployment keeps state in memory (fine for a sentinel that
re-scans every few minutes). Swap this for a Postgres/Redis-backed store by
implementing the same methods — the API layer only talks to this interface.
"""

from __future__ import annotations

import threading

from .models import Finding, FindingStatus, ScanReport


class FindingStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._findings: dict[str, Finding] = {}
        self._reports: list[ScanReport] = []

    def upsert_report(self, report: ScanReport) -> None:
        with self._lock:
            self._reports.append(report)
            for finding in report.findings:
                existing = self._findings.get(finding.id)
                # A finding that was remediated and then re-appears is drift
                # again: reopen it instead of silently keeping it closed.
                if existing is not None and existing.status == FindingStatus.REMEDIATED:
                    finding.status = FindingStatus.OPEN
                self._findings[finding.id] = finding
            # Findings that no longer appear in a fresh scan are resolved.
            seen = {f.id for f in report.findings}
            for fid, old in self._findings.items():
                if (
                    old.provider == report.provider
                    and fid not in seen
                    and old.status == FindingStatus.OPEN
                ):
                    old.status = FindingStatus.REMEDIATED

    def list_findings(
        self,
        severity: str | None = None,
        provider: str | None = None,
        status: str | None = None,
    ) -> list[Finding]:
        with self._lock:
            out = list(self._findings.values())
        if severity:
            out = [f for f in out if f.severity.value == severity]
        if provider:
            out = [f for f in out if f.provider == provider]
        if status:
            out = [f for f in out if f.status.value == status]
        return sorted(out, key=lambda f: (f.severity.value, f.detected_at))

    def get(self, finding_id: str) -> Finding | None:
        with self._lock:
            return self._findings.get(finding_id)

    def update(self, finding: Finding) -> None:
        with self._lock:
            self._findings[finding.id] = finding

    def latest_reports(self, limit: int = 10) -> list[ScanReport]:
        with self._lock:
            return list(self._reports[-limit:])

    def compliance_summary(self) -> dict:
        """Per-provider compliance snapshot from the latest scan."""
        summary: dict[str, dict] = {}
        for report in reversed(self.latest_reports(limit=50)):
            if report.provider not in summary:
                summary[report.provider] = {
                    "compliance_score": report.compliance_score,
                    "resources_scanned": report.resources_scanned,
                    "checks_run": report.checks_run,
                    "open_findings": len(
                        [f for f in report.findings if f.status == FindingStatus.OPEN]
                    ),
                    "findings_by_severity": report.findings_by_severity,
                    "last_scan": report.finished_at.isoformat(),
                }
        open_total = len(self.list_findings(status="open"))
        return {"providers": summary, "open_findings_total": open_total}
