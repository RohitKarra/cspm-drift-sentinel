"""CIS-style compliance checks over normalized cloud resources.

Each check is a pure function: resource in, CheckResult out. The auditor in
``scanner.py`` fans these out over every resource a provider returns.
"""

from __future__ import annotations

import hashlib

from .models import Bucket, CheckResult, Finding, IamRole, ResourceType, Severity

# ---------------------------------------------------------------------------
# Bucket checks (AWS S3 / GCP GCS) — CIS Benchmark v1.5 style
# ---------------------------------------------------------------------------


def check_versioning(bucket: Bucket) -> CheckResult:
    passed = bucket.versioning_enabled
    return CheckResult(
        check_id="CSPM-STORAGE-01",
        check_name="Bucket versioning enabled",
        resource_type=bucket.resource_type,
        resource_id=bucket.name,
        provider=bucket.provider,
        passed=passed,
        severity=Severity.HIGH,
        detail=(
            "Versioning is enabled; object history is recoverable."
            if passed
            else "Versioning is DISABLED — deleted/overwritten objects cannot be recovered."
        ),
    )


def check_customer_managed_encryption(bucket: Bucket) -> CheckResult:
    passed = bucket.encryption_type in ("sse-kms", "customer-managed")
    return CheckResult(
        check_id="CSPM-STORAGE-02",
        check_name="Customer-managed encryption key (CMK) in use",
        resource_type=bucket.resource_type,
        resource_id=bucket.name,
        provider=bucket.provider,
        passed=passed,
        severity=Severity.HIGH,
        detail=(
            f"Encrypted with customer-managed key {bucket.kms_key_id}."
            if passed
            else f"Encryption is '{bucket.encryption_type}' — no customer-managed key; "
            "the cloud provider holds the only key material."
        ),
    )


def check_key_rotation(bucket: Bucket) -> CheckResult:
    # Rotation only applies when a CMK exists; otherwise the check is not
    # applicable and is reported as passed with an INFO-style detail so it
    # does not double-count the missing-CMK finding above.
    if bucket.encryption_type not in ("sse-kms", "customer-managed"):
        return CheckResult(
            check_id="CSPM-STORAGE-03",
            check_name="KMS key rotation enabled",
            resource_type=bucket.resource_type,
            resource_id=bucket.name,
            provider=bucket.provider,
            passed=True,
            severity=Severity.LOW,
            detail="Not applicable — no customer-managed key configured (see CSPM-STORAGE-02).",
        )
    passed = bucket.kms_key_rotation_enabled
    return CheckResult(
        check_id="CSPM-STORAGE-03",
        check_name="KMS key rotation enabled",
        resource_type=bucket.resource_type,
        resource_id=bucket.name,
        provider=bucket.provider,
        passed=passed,
        severity=Severity.MEDIUM,
        detail=(
            "Automatic annual key rotation is enabled."
            if passed
            else "Key rotation is DISABLED for the customer-managed key."
        ),
    )


def check_public_access_blocked(bucket: Bucket) -> CheckResult:
    passed = bucket.public_access_blocked and not bucket.public_acl
    detail = "Public access is blocked and no public ACL is attached."
    if bucket.public_acl:
        detail = "Bucket grants a PUBLIC ACL (allUsers / AllUsers) — data is internet-readable."
    elif not bucket.public_access_blocked:
        detail = "Public access block is NOT enabled — the bucket can be made public."
    return CheckResult(
        check_id="CSPM-STORAGE-04",
        check_name="Public access blocked",
        resource_type=bucket.resource_type,
        resource_id=bucket.name,
        provider=bucket.provider,
        passed=passed,
        severity=Severity.CRITICAL,
        detail=detail,
    )


BUCKET_CHECKS = [
    check_versioning,
    check_customer_managed_encryption,
    check_key_rotation,
    check_public_access_blocked,
]

# ---------------------------------------------------------------------------
# IAM checks
# ---------------------------------------------------------------------------


def check_no_wildcard_iam(role: IamRole) -> CheckResult:
    passed = not role.wildcard_actions
    return CheckResult(
        check_id="CSPM-IAM-01",
        check_name="No wildcard IAM actions on wildcard resources",
        resource_type=ResourceType.IAM_ROLE,
        resource_id=role.name,
        provider=role.provider,
        passed=passed,
        severity=Severity.CRITICAL,
        detail=(
            "Role follows least privilege."
            if passed
            else f"Role grants Action '*' on Resource '*' (services: "
            f"{', '.join(role.overly_broad_services) or 'all'}) — full account compromise "
            "if credentials leak."
        ),
    )


IAM_CHECKS = [check_no_wildcard_iam]

# ---------------------------------------------------------------------------
# Remediation text + finding construction
# ---------------------------------------------------------------------------

REMEDIATION_TEXT = {
    "CSPM-STORAGE-01": "Enable versioning: aws s3api put-bucket-versioning "
    "--bucket <name> --versioning-configuration Status=Enabled "
    "(GCP: gsutil versioning set on <name>).",
    "CSPM-STORAGE-02": "Enable default encryption with a customer-managed KMS key and "
    "re-encrypt existing objects (S3 Batch Operations / GCS rewrite).",
    "CSPM-STORAGE-03": "Enable automatic annual rotation on the KMS key "
    "(aws kms enable-key-rotation / GCP key rotation period).",
    "CSPM-STORAGE-04": "Enable all four public-access-block settings and remove any "
    "public ACL grants immediately.",
    "CSPM-IAM-01": "Replace wildcard actions with least-privilege permissions scoped "
    "to the specific actions and resources the workload needs.",
}


def finding_from_result(result: CheckResult) -> Finding:
    """Build a stable-ID finding from a failed check result."""
    digest = hashlib.sha256(
        f"{result.check_id}:{result.provider}:{result.resource_id}".encode()
    ).hexdigest()[:12]
    return Finding(
        id=f"fnd-{digest}",
        check_id=result.check_id,
        title=f"{result.check_name} — {result.resource_id}",
        description=result.detail,
        resource_type=result.resource_type,
        resource_id=result.resource_id,
        provider=result.provider,
        severity=result.severity,
        remediation=REMEDIATION_TEXT.get(result.check_id, "See CIS benchmark guidance."),
    )


def run_bucket_checks(bucket: Bucket) -> list[CheckResult]:
    return [fn(bucket) for fn in BUCKET_CHECKS]


def run_iam_checks(role: IamRole) -> list[CheckResult]:
    return [fn(role) for fn in IAM_CHECKS]
