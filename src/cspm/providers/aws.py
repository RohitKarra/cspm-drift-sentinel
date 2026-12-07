"""Live AWS provider via boto3.

boto3 is imported lazily inside the methods so the package imports cleanly
on machines without AWS credentials or the SDK installed. All blocking boto3
calls run in a thread via asyncio.to_thread so the FastAPI event loop stays
responsive.
"""

from __future__ import annotations

import asyncio

from ..config import CloudProvider, Settings
from ..models import Bucket, IamRole


class AwsProvider(CloudProvider):
    name = "aws"

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings()

    def _s3(self):
        import boto3

        return boto3.client("s3", region_name=self.settings.aws_region)

    def _iam(self):
        import boto3

        return boto3.client("iam", region_name=self.settings.aws_region)

    def _list_buckets_sync(self) -> list[Bucket]:
        s3 = self._s3()
        buckets: list[Bucket] = []
        for entry in s3.list_buckets().get("Buckets", []):
            name = entry["Name"]
            try:
                versioning = s3.get_bucket_versioning(Bucket=name).get("Status") == "Enabled"
            except Exception:
                versioning = False
            encryption_type = "none"
            kms_key_id = None
            rotation = False
            try:
                rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"][
                    "Rules"
                ]
                sse = rules[0]["ApplyServerSideEncryptionByDefault"]
                if sse.get("SSEAlgorithm") == "aws:kms":
                    encryption_type = "sse-kms"
                    kms_key_id = sse.get("KMSMasterKeyID")
                else:
                    encryption_type = "sse-s3"
            except Exception:
                pass
            if kms_key_id:
                try:
                    import boto3

                    kms = boto3.client("kms", region_name=self.settings.aws_region)
                    rotation = bool(
                        kms.get_key_rotation_status(KeyId=kms_key_id).get("KeyRotationEnabled")
                    )
                except Exception:
                    rotation = False
            try:
                pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
                public_blocked = all(pab.values())
            except Exception:
                public_blocked = False
            try:
                acl = s3.get_bucket_acl(Bucket=name)
                public_acl = any(
                    g.get("Grantee", {}).get("URI", "").endswith("AllUsers")
                    for g in acl.get("Grants", [])
                )
            except Exception:
                public_acl = False
            try:
                location = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
                region = location or "us-east-1"
            except Exception:
                region = self.settings.aws_region
            buckets.append(
                Bucket(
                    name=name,
                    provider="aws",
                    region=region,
                    versioning_enabled=versioning,
                    encryption_type=encryption_type,
                    kms_key_id=kms_key_id,
                    kms_key_rotation_enabled=rotation,
                    public_access_blocked=public_blocked,
                    public_acl=public_acl,
                )
            )
        return buckets

    def _list_roles_sync(self) -> list[IamRole]:
        iam = self._iam()
        roles: list[IamRole] = []
        for role in iam.list_roles().get("Roles", []):
            name = role["RoleName"]
            wildcard = False
            try:
                for policy_name in iam.list_attached_role_policies(RoleName=name).get(
                    "AttachedPolicies", []
                ):
                    policy = iam.get_policy(PolicyArn=policy_name["PolicyArn"])["Policy"]
                    version = iam.get_policy_version(
                        PolicyArn=policy_name["PolicyArn"],
                        VersionId=policy["DefaultVersionId"],
                    )["PolicyVersion"]["Document"]
                    for stmt in version.get("Statement", []):
                        actions = stmt.get("Action", [])
                        if isinstance(actions, str):
                            actions = [actions]
                        resources = stmt.get("Resource", [])
                        if isinstance(resources, str):
                            resources = [resources]
                        if "*" in actions and "*" in resources:
                            wildcard = True
            except Exception:
                pass
            roles.append(IamRole(name=name, provider="aws", wildcard_actions=wildcard))
        return roles

    async def list_buckets(self) -> list[Bucket]:
        return await asyncio.to_thread(self._list_buckets_sync)

    async def list_iam_roles(self) -> list[IamRole]:
        return await asyncio.to_thread(self._list_roles_sync)
