"""API tests: FastAPI TestClient against the auditing service."""



def test_health(api_client):
    resp = api_client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_root(api_client):
    resp = api_client.get("/")
    assert resp.status_code == 200
    body = resp.json()
    assert body["service"] == "cspm-drift-sentinel"
    assert body["provider_mode"] == "mock"


def test_scan_mock_providers(api_client):
    resp = api_client.post("/scan")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_findings"] > 0
    providers = {r["provider"] for r in body["reports"]}
    assert providers == {"aws", "gcp"}
    # The seeded fixtures: aws has 3 buckets + 2 roles, gcp 2 buckets + 1 role.
    aws_report = next(r for r in body["reports"] if r["provider"] == "aws")
    assert aws_report["resources_scanned"] == 5
    # prod-data-lake is fully compliant; legacy-uploads + backups-2024 +
    # legacy-admin role must produce findings.
    assert aws_report["compliance_score"] < 100.0
    assert aws_report["compliance_score"] > 0.0


def test_scan_single_provider(api_client):
    resp = api_client.post("/scan?provider=gcp")
    assert resp.status_code == 200
    assert len(resp.json()["reports"]) == 1
    assert resp.json()["reports"][0]["provider"] == "gcp"


def test_scan_unknown_provider(api_client):
    resp = api_client.post("/scan?provider=azure")
    assert resp.status_code == 400


def test_findings_after_scan(api_client):
    api_client.post("/scan")
    resp = api_client.get("/findings")
    assert resp.status_code == 200
    findings = resp.json()
    assert len(findings) > 0
    # The public legacy bucket must surface as a CRITICAL finding.
    critical = [f for f in findings if f["severity"] == "critical"]
    assert any(
        f["check_id"] == "CSPM-STORAGE-04" and f["resource_id"] == "legacy-uploads"
        for f in critical
    )
    # Filter by severity works.
    resp = api_client.get("/findings?severity=critical")
    assert all(f["severity"] == "critical" for f in resp.json())
    # Filter by provider works.
    resp = api_client.get("/findings?provider=gcp")
    assert all(f["provider"] == "gcp" for f in resp.json())
    assert len(resp.json()) > 0


def test_get_finding_by_id(api_client):
    api_client.post("/scan")
    findings = api_client.get("/findings").json()
    fid = findings[0]["id"]
    resp = api_client.get(f"/findings/{fid}")
    assert resp.status_code == 200
    assert resp.json()["id"] == fid


def test_get_missing_finding_404(api_client):
    resp = api_client.get("/findings/fnd-doesnotexist")
    assert resp.status_code == 404


def test_compliance_summary(api_client):
    api_client.post("/scan")
    resp = api_client.get("/compliance")
    assert resp.status_code == 200
    body = resp.json()
    assert "aws" in body["providers"]
    assert "gcp" in body["providers"]
    assert body["providers"]["aws"]["compliance_score"] < 100.0
    assert body["open_findings_total"] > 0


def test_metrics_endpoint(api_client):
    api_client.post("/scan")
    resp = api_client.get("/metrics")
    assert resp.status_code == 200
    text = resp.text
    assert "cspm_scans_total" in text
    assert "cspm_compliance_score" in text
    assert "cspm_findings_total" in text
    assert "cspm_open_findings" in text


def test_providers_endpoint(api_client):
    resp = api_client.get("/providers")
    assert resp.status_code == 200
    assert resp.json()["available"] == ["aws", "gcp"]
