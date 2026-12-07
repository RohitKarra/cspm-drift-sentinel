"""Webhook tests: pure handler logic + HTTP endpoint."""

from cspm.webhook.handler import (
    admission_review_for,
    handle_admission_review,
    sample_deployment,
    validate_pod_spec,
)


def test_compliant_deployment_allowed():
    review = admission_review_for(sample_deployment(compliant=True))
    resp = handle_admission_review(review)
    assert resp["response"]["allowed"] is True
    assert resp["response"]["uid"] == "test-uid"
    assert "status" not in resp["response"]


def test_noncompliant_deployment_denied():
    review = admission_review_for(sample_deployment(compliant=False))
    resp = handle_admission_review(review)
    assert resp["response"]["allowed"] is False
    assert resp["response"]["status"]["code"] == 403
    msg = resp["response"]["status"]["message"]
    assert "W1" in msg  # :latest image
    assert "W3" in msg  # privileged
    assert "W5" in msg  # no limits


def test_latest_image_denied():
    spec = {
        "containers": [
            {
                "name": "app",
                "image": "nginx:latest",
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}},
                "securityContext": {
                    "runAsNonRoot": True,
                    "allowPrivilegeEscalation": False,
                },
            }
        ]
    }
    violations = validate_pod_spec(spec)
    assert any(v.startswith("W1") for v in violations)
    assert not any(v.startswith("W2") for v in violations)


def test_untagged_image_denied():
    spec = {
        "containers": [
            {
                "name": "app",
                "image": "nginx",
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}},
                "securityContext": {
                    "runAsNonRoot": True,
                    "allowPrivilegeEscalation": False,
                },
            }
        ]
    }
    assert any(v.startswith("W1") for v in validate_pod_spec(spec))


def test_digest_image_allowed():
    spec = {
        "containers": [
            {
                "name": "app",
                "image": "nginx@sha256:deadbeef",
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}},
                "securityContext": {
                    "runAsNonRoot": True,
                    "allowPrivilegeEscalation": False,
                },
            }
        ]
    }
    assert validate_pod_spec(spec) == []


def test_root_user_denied():
    spec = {
        "containers": [
            {
                "name": "app",
                "image": "app:1.0.0",
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}},
                "securityContext": {
                    "runAsUser": 0,
                    "allowPrivilegeEscalation": False,
                },
            }
        ]
    }
    assert any(v.startswith("W2") for v in validate_pod_spec(spec))


def test_host_network_denied():
    spec = {
        "hostNetwork": True,
        "containers": [
            {
                "name": "app",
                "image": "app:1.0.0",
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}},
                "securityContext": {
                    "runAsNonRoot": True,
                    "allowPrivilegeEscalation": False,
                },
            }
        ],
    }
    assert any(v.startswith("W4") for v in validate_pod_spec(spec))


def test_unknown_kind_allowed_through():
    review = admission_review_for(
        {"kind": "ConfigMap", "metadata": {"name": "cfg"}}, uid="u-1"
    )
    assert handle_admission_review(review)["response"]["allowed"] is True


def test_webhook_http_endpoint_allows_compliant(webhook_client):
    review = admission_review_for(sample_deployment(compliant=True))
    resp = webhook_client.post("/validate", json=review)
    assert resp.status_code == 200
    assert resp.json()["response"]["allowed"] is True


def test_webhook_http_endpoint_denies_noncompliant(webhook_client):
    review = admission_review_for(sample_deployment(compliant=False))
    resp = webhook_client.post("/validate", json=review)
    assert resp.status_code == 200
    assert resp.json()["response"]["allowed"] is False


def test_webhook_health(webhook_client):
    assert webhook_client.get("/health").status_code == 200
