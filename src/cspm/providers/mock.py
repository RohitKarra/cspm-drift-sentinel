"""Mock cloud providers — the default, credential-free data source.

The seeded fixtures deliberately mix compliant and drifted resources so the
auditor, webhook, and remediation engine can be exercised end-to-end with no
real cloud account. Tests inject their own buckets via the constructor.
"""

from __future__ import annotations

from ..config import CloudProvider
from ..models import Bucket, IamRole


class MockAwsProvider(CloudProvider):
    name = "aws"

    def __init__(self, buckets: list[Bucket] | None = None, roles: list[IamRole] | None = None):
        self._buckets = buckets if buckets is not None else self._default_buckets()
        self._roles = roles if roles is not None else self._default_roles()

    @staticmethod
    def _default_buckets() -> list[Bucket]:
        return [
            # Fully compliant reference bucket.
            Bucket(
                name="prod-data-lake",
                provider="aws",
                region="us-east-1",
                versioning_enabled=True,
                encryption_type="sse-kms",
                kms_key_id="arn:aws:kms:us-east-1:123456789012:key/aaaabbbb-1111-2222-3333-444455556666",
                kms_key_rotation_enabled=True,
                public_access_blocked=True,
                public_acl=False,
            ),
            # Drifted legacy bucket: no versioning, no encryption, public ACL.
            Bucket(
                name="legacy-uploads",
                provider="aws",
                region="us-east-1",
                versioning_enabled=False,
                encryption_type="none",
                kms_key_id=None,
                kms_key_rotation_enabled=False,
                public_access_blocked=False,
                public_acl=True,
            ),
            # Partially compliant: versioned + public-blocked, but SSE-S3
            # (not customer-managed KMS) and key rotation not applicable.
            Bucket(
                name="backups-2024",
                provider="aws",
                region="us-west-2",
                versioning_enabled=True,
                encryption_type="sse-s3",
                kms_key_id=None,
                kms_key_rotation_enabled=False,
                public_access_blocked=True,
                public_acl=False,
            ),
        ]

    @staticmethod
    def _default_roles() -> list[IamRole]:
        return [
            IamRole(name="app-readonly", provider="aws", wildcard_actions=False),
            IamRole(
                name="legacy-admin",
                provider="aws",
                wildcard_actions=True,
                overly_broad_services=["s3", "ec2", "iam"],
            ),
        ]

    async def list_buckets(self) -> list[Bucket]:
        return list(self._buckets)

    async def list_iam_roles(self) -> list[IamRole]:
        return list(self._roles)


class MockGcpProvider(CloudProvider):
    name = "gcp"

    def __init__(self, buckets: list[Bucket] | None = None, roles: list[IamRole] | None = None):
        self._buckets = buckets if buckets is not None else self._default_buckets()
        self._roles = roles if roles is not None else self._default_roles()

    @staticmethod
    def _default_buckets() -> list[Bucket]:
        return [
            Bucket(
                name="gcs-analytics",
                provider="gcp",
                region="us-central1",
                versioning_enabled=True,
                encryption_type="customer-managed",
                kms_key_id="projects/demo/locations/us/keyRings/demo/cryptoKeys/analytics",
                kms_key_rotation_enabled=True,
                public_access_blocked=True,
                public_acl=False,
                uniform_bucket_level_access=True,
            ),
            Bucket(
                name="gcs-public-assets",
                provider="gcp",
                region="us-central1",
                versioning_enabled=False,
                encryption_type="google-managed",
                kms_key_id=None,
                kms_key_rotation_enabled=False,
                public_access_blocked=False,
                public_acl=True,
                uniform_bucket_level_access=False,
            ),
        ]

    @staticmethod
    def _default_roles() -> list[IamRole]:
        return [
            IamRole(name="gke-workload-identity", provider="gcp", wildcard_actions=False),
        ]

    async def list_buckets(self) -> list[Bucket]:
        return list(self._buckets)

    async def list_iam_roles(self) -> list[IamRole]:
        return list(self._roles)
