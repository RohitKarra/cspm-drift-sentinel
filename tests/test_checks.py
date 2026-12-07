"""Unit tests: CIS-style checks against known-good and known-bad buckets."""

from cspm.checks import (
    check_customer_managed_encryption,
    check_key_rotation,
    check_no_wildcard_iam,
    check_public_access_blocked,
    check_versioning,
    finding_from_result,
)
from cspm.models import Bucket, IamRole
from cspm.providers.mock import MockAwsProvider, MockGcpProvider


def compliant_bucket() -> Bucket:
    return Bucket(
        name="good",
        provider="aws",
        versioning_enabled=True,
        encryption_type="sse-kms",
        kms_key_id="arn:aws:kms:us-east-1:123456789012:key/abc",
        kms_key_rotation_enabled=True,
        public_access_blocked=True,
        public_acl=False,
    )


def drifted_bucket() -> Bucket:
    return Bucket(
        name="bad",
        provider="aws",
        versioning_enabled=False,
        encryption_type="none",
        kms_key_rotation_enabled=False,
        public_access_blocked=False,
        public_acl=True,
    )


def test_versioning_check():
    assert check_versioning(compliant_bucket()).passed is True
    assert check_versioning(drifted_bucket()).passed is False


def test_cmk_encryption_check():
    assert check_customer_managed_encryption(compliant_bucket()).passed is True
    assert check_customer_managed_encryption(drifted_bucket()).passed is False
    # SSE-S3 (provider-managed) does NOT satisfy the CMK requirement.
    sse_s3 = compliant_bucket()
    sse_s3.encryption_type = "sse-s3"
    sse_s3.kms_key_id = None
    assert check_customer_managed_encryption(sse_s3).passed is False


def test_key_rotation_check():
    assert check_key_rotation(compliant_bucket()).passed is True
    no_rotation = compliant_bucket()
    no_rotation.kms_key_rotation_enabled = False
    assert check_key_rotation(no_rotation).passed is False
    # No CMK at all -> not applicable, reported as passed (no double-count).
    assert check_key_rotation(drifted_bucket()).passed is True


def test_public_access_check():
    assert check_public_access_blocked(compliant_bucket()).passed is True
    assert check_public_access_blocked(drifted_bucket()).passed is False
    # Public block on but a public ACL attached still fails.
    sneaky = compliant_bucket()
    sneaky.public_acl = True
    assert check_public_access_blocked(sneaky).passed is False


def test_iam_wildcard_check():
    assert check_no_wildcard_iam(IamRole(name="ok", provider="aws")).passed is True
    assert (
        check_no_wildcard_iam(
            IamRole(name="bad", provider="aws", wildcard_actions=True)
        ).passed
        is False
    )


def test_finding_ids_are_stable_and_unique_per_resource():
    f1 = finding_from_result(check_versioning(drifted_bucket()))
    f2 = finding_from_result(check_versioning(drifted_bucket()))
    assert f1.id == f2.id  # same check + resource -> same id (idempotent store)
    other = drifted_bucket()
    other.name = "different-bucket"
    f3 = finding_from_result(check_versioning(other))
    assert f3.id != f1.id
    assert f1.severity.value == "high"
    assert "Versioning" in f1.remediation or "versioning" in f1.remediation.lower()


async def test_mock_aws_provider_fixtures():
    provider = MockAwsProvider()
    buckets = await provider.list_buckets()
    assert {b.name for b in buckets} == {"prod-data-lake", "legacy-uploads", "backups-2024"}
    by_name = {b.name: b for b in buckets}
    assert by_name["prod-data-lake"].versioning_enabled is True
    assert by_name["legacy-uploads"].is_publicly_exposed is True
    roles = await provider.list_iam_roles()
    assert any(r.wildcard_actions for r in roles)


async def test_mock_gcp_provider_fixtures():
    provider = MockGcpProvider()
    buckets = await provider.list_buckets()
    assert {b.name for b in buckets} == {"gcs-analytics", "gcs-public-assets"}
    by_name = {b.name: b for b in buckets}
    assert by_name["gcs-analytics"].encryption_type == "customer-managed"
    assert by_name["gcs-public-assets"].is_publicly_exposed is True
