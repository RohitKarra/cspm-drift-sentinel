"""Remediation engine tests — dry-run only, no network calls."""

import httpx

from cspm.config import Settings
from cspm.models import Finding, ResourceType, Severity
from cspm.remediation import (
    RemediationEngine,
    build_github_pr_payload,
    build_gitops_sync_payload,
    build_plan,
)


def _finding() -> Finding:
    return Finding(
        id="fnd-test123",
        check_id="CSPM-STORAGE-04",
        title="Public access blocked — legacy-uploads",
        description="Bucket grants a PUBLIC ACL — data is internet-readable.",
        resource_type=ResourceType.S3_BUCKET,
        resource_id="legacy-uploads",
        provider="aws",
        severity=Severity.CRITICAL,
        remediation="Enable all four public-access-block settings.",
    )


def test_plan_steps_cover_full_loop():
    plan = build_plan(_finding(), dry_run=True)
    assert plan.dry_run is True
    assert plan.gitops_sync is True
    assert len(plan.steps) >= 4
    assert any("PR" in s for s in plan.steps)
    assert any("GitOps" in s for s in plan.steps)


def test_pr_payload_shape():
    finding = _finding()
    payload = build_github_pr_payload(
        finding, build_plan(finding), "RohitKarra/cspm-drift-sentinel"
    )
    assert payload["draft"] is True
    assert payload["base"] == "main"
    assert payload["head"] == "cspm-remediate/fnd-test123"
    assert "legacy-uploads" in payload["title"]
    assert "CSPM-STORAGE-04" in payload["body"]
    assert "block_public_acls" in payload["body"]
    assert payload["repo"] == "RohitKarra/cspm-drift-sentinel"


def test_gitops_payload_shape():
    payload = build_gitops_sync_payload(_finding(), build_plan(_finding()))
    assert payload["event"] == "cspm.drift.remediation"
    assert payload["resource_id"] == "legacy-uploads"
    assert payload["dry_run"] is True


async def test_dry_run_makes_no_network_call():
    # A client that explodes if any request is attempted proves dry-run
    # never touches the network.
    def _boom(request: httpx.Request):
        raise AssertionError("dry-run must not make HTTP requests")

    transport = httpx.MockTransport(_boom)
    async with httpx.AsyncClient(transport=transport) as client:
        engine = RemediationEngine(Settings(remediation_dry_run=True), client=client)
        result = await engine.remediate(_finding())
    assert result.status == "dry_run"
    assert result.dry_run is True
    assert result.pr_payload is not None
    assert result.gitops_payload is not None
    assert "nothing sent" in result.message


async def test_live_mode_without_token_fails_safe():
    engine = RemediationEngine(Settings(remediation_dry_run=False, github_token=""))
    result = await engine.remediate(_finding())
    assert result.status == "failed"
    assert "GITHUB_TOKEN" in result.message


async def test_live_mode_opens_draft_pr_via_mocked_github():
    def _github(request: httpx.Request):
        assert request.url.path.endswith("/pulls")
        assert request.headers["Authorization"] == "Bearer fake-token"
        body = request.read()
        assert b"draft" in body
        return httpx.Response(
            201, json={"html_url": "https://github.com/RohitKarra/cspm-drift-sentinel/pull/1"}
        )

    transport = httpx.MockTransport(_github)
    async with httpx.AsyncClient(transport=transport) as client:
        engine = RemediationEngine(
            Settings(remediation_dry_run=False, github_token="fake-token"),
            client=client,
        )
        result = await engine.remediate(_finding())
    assert result.status == "remediated"
    assert result.mttr_seconds is not None
    assert "pull/1" in result.message
