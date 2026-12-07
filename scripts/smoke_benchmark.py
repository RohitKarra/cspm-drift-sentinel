import json, time, statistics
from fastapi.testclient import TestClient
from cspm.app.main import app
from cspm.webhook.server import app as wh_app
from cspm.webhook.handler import admission_review_for, sample_deployment, handle_admission_review

with TestClient(app) as c:
    t0 = time.perf_counter()
    scans = []
    for _ in range(20):
        s = time.perf_counter()
        r = c.post("/scan")
        assert r.status_code == 200
        scans.append((time.perf_counter() - s) * 1000)
    total = time.perf_counter() - t0
    body = c.post("/scan").json()
    comp = c.get("/compliance").json()
    findings = c.get("/findings").json()
    metrics = c.get("/metrics").text
    # remediation dry-run timing
    fid = next(f["id"] for f in findings if f["check_id"] == "CSPM-STORAGE-04")
    s = time.perf_counter()
    rem = c.post(f"/remediate/{fid}")
    rem_ms = (time.perf_counter() - s) * 1000
    assert rem.status_code == 200 and rem.json()["status"] == "dry_run"

print("scan_ms mean=%.2f p50=%.2f p95=%.2f min=%.2f max=%.2f (n=20)" % (
    statistics.mean(scans), statistics.median(scans),
    sorted(scans)[int(0.95*len(scans))-1], min(scans), max(scans)))
print("total_findings:", body["total_findings"])
for rep in body["reports"]:
    print(f"  {rep['provider']}: resources={rep['resources_scanned']} checks={rep['checks_run']} "
          f"findings={len(rep['findings'])} score={rep['compliance_score']}")
print("compliance:", json.dumps(comp, indent=1)[:400])
print("remediate dry-run ms: %.2f" % rem_ms)
print("metrics has cspm_scans_total:", "cspm_scans_total" in metrics)

# webhook decision latency (pure handler)
t = []
for _ in range(1000):
    s = time.perf_counter()
    handle_admission_review(admission_review_for(sample_deployment(compliant=False)))
    t.append((time.perf_counter() - s) * 1e6)
print("webhook decision us mean=%.1f p95=%.1f (n=1000)" % (statistics.mean(t), sorted(t)[949]))
assert handle_admission_review(admission_review_for(sample_deployment(compliant=True)))["response"]["allowed"] is True
print("SMOKE OK")
