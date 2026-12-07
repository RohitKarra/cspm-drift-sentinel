"""Integration tests: scan -> finding -> remediate, and manifest validity."""

import glob
import json

import yaml

from cspm.app.main import store
from cspm.checks import finding_from_result, run_bucket_checks
from cspm.config import Settings
from cspm.models import Bucket
from cspm.providers.mock import MockAwsProvider
from cspm.remediation import RemediationEngine
from cspm.scanner import audit_provider


async def test_full_detect_remediate_loop():
    report = await audit_provider(MockAwsProvider())
    assert report.compliance_score < 100.0
    store.upsert_report(report)
    open_findings = store.list_findings(status="open")
    assert open_findings, "mock fixtures must produce open findings"

    target = next(f for f in open_findings if f.check_id == "CSPM-STORAGE-04")
    engine = RemediationEngine(Settings(remediation_dry_run=True))
    result = await engine.remediate(target)
    assert result.status == "dry_run"
    assert result.pr_payload["draft"] is True
    # Dry-run must NOT close the finding — the drift is still real.
    assert store.get(target.id).status.value == "open"


async def test_rescan_closes_fixed_finding():
    # Scan 1: drifted bucket open.
    drifted = Bucket(name="fixme", provider="aws", public_acl=True)
    report = await audit_provider(MockAwsProvider(buckets=[drifted], roles=[]))
    store.upsert_report(report)
    assert store.get(finding_from_result(run_bucket_checks(drifted)[3]).id) is not None

    # Scan 2: same bucket now compliant -> finding auto-resolves.
    fixed = Bucket(
        name="fixme",
        provider="aws",
        versioning_enabled=True,
        encryption_type="sse-kms",
        kms_key_id="arn:aws:kms:us-east-1:123456789012:key/abc",
        kms_key_rotation_enabled=True,
        public_access_blocked=True,
    )
    report2 = await audit_provider(MockAwsProvider(buckets=[fixed], roles=[]))
    assert report2.compliance_score == 100.0
    store.upsert_report(report2)
    assert store.get(finding_from_result(run_bucket_checks(drifted)[3]).id).status.value == (
        "remediated"
    )


def test_all_yaml_manifests_parse():
    yaml_files = [
        p
        for p in glob.glob("**/*.y*ml", recursive=True)
        if ".venv" not in p and "node_modules" not in p
    ]
    assert yaml_files, "expected YAML manifests to exist"
    for path in yaml_files:
        with open(path) as f:
            docs = list(yaml.safe_load_all(f))
        assert docs, f"{path} parsed to no documents"
        for doc in docs:
            assert isinstance(doc, dict), f"{path} has a non-mapping document"


def test_grafana_dashboard_is_valid_json():
    with open("observability/grafana-dashboard.json") as f:
        dashboard = json.load(f)
    assert dashboard["title"].startswith("CSPM Drift Sentinel")
    assert len(dashboard["panels"]) >= 5
    exprs = [t["expr"] for p in dashboard["panels"] for t in p.get("targets", [])]
    assert any("cspm_compliance_score" in e for e in exprs)
    assert any("cspm_remediation_duration_seconds" in e for e in exprs)


def test_docker_compose_parses():
    with open("docker-compose.yml") as f:
        compose = yaml.safe_load(f)
    assert "api" in compose["services"]
    assert "prometheus" in compose["services"]
    assert "grafana" in compose["services"]
    assert compose["services"]["api"]["ports"] == ["8000:8000"]
