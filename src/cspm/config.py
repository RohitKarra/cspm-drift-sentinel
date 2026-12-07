"""Provider abstraction + configuration.

A provider is anything that can enumerate buckets / IAM roles for one cloud.
The mock providers are the default and need no credentials; the AWS and GCP
providers lazily import boto3 / google-cloud-storage only when selected, so
installing the service never requires cloud SDKs at import time.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from .models import Bucket, IamRole


class CloudProvider(ABC):
    """Async interface every cloud provider must implement."""

    name: str = "base"

    @abstractmethod
    async def list_buckets(self) -> list[Bucket]:
        """Return every object-storage bucket visible to this provider."""

    @abstractmethod
    async def list_iam_roles(self) -> list[IamRole]:
        """Return IAM roles / service accounts visible to this provider."""

    async def get_bucket(self, name: str) -> Bucket | None:
        for bucket in await self.list_buckets():
            if bucket.name == name:
                return bucket
        return None


@dataclass
class Settings:
    """Runtime settings, overridable via environment variables."""

    provider: str = field(default_factory=lambda: os.getenv("CSPM_PROVIDER", "mock"))
    aws_region: str = field(default_factory=lambda: os.getenv("AWS_REGION", "us-east-1"))
    gcp_project_id: str = field(default_factory=lambda: os.getenv("GCP_PROJECT_ID", ""))
    remediation_dry_run: bool = field(
        default_factory=lambda: os.getenv("CSPM_REMEDIATION_DRY_RUN", "true").lower()
        in ("1", "true", "yes")
    )
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", ""))
    github_remediation_repo: str = field(
        default_factory=lambda: os.getenv(
            "GITHUB_REMEDIATION_REPO", "RohitKarra/cspm-drift-sentinel"
        )
    )
    gitops_sync_url: str = field(default_factory=lambda: os.getenv("GITOPS_SYNC_URL", ""))
    otel_endpoint: str = field(
        default_factory=lambda: os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
    )
    scan_interval_seconds: int = field(
        default_factory=lambda: int(os.getenv("CSPM_SCAN_INTERVAL_SECONDS", "300"))
    )


def get_providers(settings: Settings) -> list[CloudProvider]:
    """Build the provider set for the configured CSPM_PROVIDER value.

    Accepted values: "mock" (default), "aws", "gcp", "all".
    """
    from .providers.aws import AwsProvider
    from .providers.gcp import GcpProvider
    from .providers.mock import MockAwsProvider, MockGcpProvider

    selected = settings.provider.strip().lower()
    if selected == "all":
        return [MockAwsProvider(), MockGcpProvider(), AwsProvider(settings), GcpProvider(settings)]
    if selected == "aws":
        return [AwsProvider(settings)]
    if selected == "gcp":
        return [GcpProvider(settings)]
    # default: mock-first, no credentials required
    return [MockAwsProvider(), MockGcpProvider()]
