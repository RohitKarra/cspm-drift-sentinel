"""Shared data models for cspm-drift-sentinel.

All models are plain Pydantic v2 types so they can be serialized straight
into API responses, GitHub PR bodies, and Prometheus label values.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ResourceType(str, Enum):
    S3_BUCKET = "s3_bucket"
    GCS_BUCKET = "gcs_bucket"
    IAM_ROLE = "iam_role"
    K8S_WORKLOAD = "k8s_workload"


class FindingStatus(str, Enum):
    OPEN = "open"
    REMEDIATED = "remediated"
    ACKNOWLEDGED = "acknowledged"
    DRY_RUN = "dry_run"


class Bucket(BaseModel):
    """Normalized view of an object-storage bucket across AWS S3 and GCP GCS."""

    name: str
    provider: str  # "aws" | "gcp"
    region: str = "us-east-1"
    versioning_enabled: bool = False
    # Encryption: "none" | "sse-s3" | "sse-kms" | "google-managed" | "customer-managed"
    encryption_type: str = "none"
    kms_key_id: str | None = None
    kms_key_rotation_enabled: bool = False
    public_access_blocked: bool = False
    public_acl: bool = False
    uniform_bucket_level_access: bool = False

    @property
    def resource_type(self) -> ResourceType:
        return ResourceType.S3_BUCKET if self.provider == "aws" else ResourceType.GCS_BUCKET

    @property
    def is_publicly_exposed(self) -> bool:
        return self.public_acl or not self.public_access_blocked


class IamRole(BaseModel):
    """Normalized view of an IAM role / service account."""

    name: str
    provider: str
    wildcard_actions: bool = False  # policy grants Action: "*" on Resource: "*"
    overly_broad_services: list[str] = Field(default_factory=list)


class CheckResult(BaseModel):
    check_id: str
    check_name: str
    resource_type: ResourceType
    resource_id: str
    provider: str
    passed: bool
    severity: Severity
    detail: str


class Finding(BaseModel):
    id: str
    check_id: str
    title: str
    description: str
    resource_type: ResourceType
    resource_id: str
    provider: str
    severity: Severity
    status: FindingStatus = FindingStatus.OPEN
    remediation: str = ""
    detected_at: datetime = Field(default_factory=utcnow)
    remediated_at: datetime | None = None

    @property
    def mttr_seconds(self) -> float | None:
        """Mean-time-to-remediate for this finding, once remediated."""
        if self.remediated_at is None:
            return None
        return (self.remediated_at - self.detected_at).total_seconds()


class ScanReport(BaseModel):
    provider: str
    started_at: datetime
    finished_at: datetime
    resources_scanned: int
    checks_run: int
    findings: list[Finding] = Field(default_factory=list)
    compliance_score: float = 100.0  # % of checks passed

    @property
    def duration_seconds(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def findings_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts


class RemediationPlan(BaseModel):
    finding_id: str
    resource_id: str
    provider: str
    action: str
    steps: list[str] = Field(default_factory=list)
    gitops_sync: bool = False
    dry_run: bool = True


class RemediationResult(BaseModel):
    finding_id: str
    status: str  # "dry_run" | "remediated" | "failed"
    dry_run: bool
    plan: RemediationPlan
    pr_payload: dict | None = None
    gitops_payload: dict | None = None
    message: str = ""
    mttr_seconds: float | None = None
