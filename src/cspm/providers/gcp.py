"""Live GCP provider via google-cloud-storage.

The SDK is imported lazily so the package imports cleanly without GCP
credentials. Blocking SDK calls run in a thread via asyncio.to_thread.
"""

from __future__ import annotations

import asyncio

from ..config import CloudProvider, Settings
from ..models import Bucket, IamRole


class GcpProvider(CloudProvider):
    name = "gcp"

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings()

    def _client(self):
        from google.cloud import storage

        return storage.Client(project=self.settings.gcp_project_id or None)

    def _list_buckets_sync(self) -> list[Bucket]:
        client = self._client()
        buckets: list[Bucket] = []
        for b in client.list_buckets():
            b.reload()
            kms_key = b.default_kms_key_name
            if kms_key:
                encryption_type = "customer-managed"
            else:
                encryption_type = "google-managed"
            # Key rotation is a property of the KMS key, not the bucket; the
            # live check below is best-effort and degrades to False.
            rotation = False
            if kms_key:
                try:
                    from google.cloud import kms as kms_module

                    kms_client = kms_module.KeyManagementServiceClient()
                    key = kms_client.get_crypto_key(request={"name": kms_key})
                    rotation = bool(
                        key.rotation_period and key.rotation_period.seconds > 0
                    )
                except Exception:
                    rotation = False
            uniform = bool(
                b.iam_configuration
                and b.iam_configuration.uniform_bucket_level_access_enabled
            )
            public_acl = False
            try:
                for entry in b.acl:
                    if entry.get("entity") in ("allUsers", "allAuthenticatedUsers"):
                        public_acl = True
            except Exception:
                public_acl = False
            buckets.append(
                Bucket(
                    name=b.name,
                    provider="gcp",
                    region=b.location or "us-central1",
                    versioning_enabled=bool(b.versioning_enabled),
                    encryption_type=encryption_type,
                    kms_key_id=kms_key,
                    kms_key_rotation_enabled=rotation,
                    public_access_blocked=uniform,
                    public_acl=public_acl,
                    uniform_bucket_level_access=uniform,
                )
            )
        return buckets

    def _list_roles_sync(self) -> list[IamRole]:
        # Service-account enumeration via the IAM Admin API is out of scope
        # for the storage-focused audit; return an empty list rather than
        # fail the whole scan when the IAM API is not enabled.
        return []

    async def list_buckets(self) -> list[Bucket]:
        return await asyncio.to_thread(self._list_buckets_sync)

    async def list_iam_roles(self) -> list[IamRole]:
        return await asyncio.to_thread(self._list_roles_sync)
