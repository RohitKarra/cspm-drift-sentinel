"""Kubernetes Validating Admission Webhook — pure policy logic.

The handler is a pure function over the AdmissionReview dict so it can be
unit-tested without a cluster, a TLS cert, or a running server. The FastAPI
wrapper lives in ``server.py``.

Policies enforced (deny with a clear reason when violated):
  W1  No `:latest` (or untagged) container images — pin a digest or tag.
  W2  Containers must not run as root (runAsNonRoot / runAsUser != 0).
  W3  No privileged containers, no privilege escalation.
  W4  No host namespaces (hostNetwork / hostPID / hostIPC).
  W5  Every container must declare CPU + memory limits.
"""

from __future__ import annotations

import copy

from ..telemetry import observe_webhook_decision


def _containers(pod_spec: dict) -> list[dict]:
    containers = list(pod_spec.get("containers", []))
    containers.extend(pod_spec.get("initContainers", []))
    return containers


def _image_is_latest(image: str) -> bool:
    if "@sha256:" in image:
        return False
    tag = image.rsplit(":", 1)[-1] if ":" in image.rsplit("/", 1)[-1] else ""
    return tag in ("", "latest")


def validate_pod_spec(pod_spec: dict) -> list[str]:
    """Return a list of policy violations for one pod spec (empty = compliant)."""
    violations: list[str] = []

    if pod_spec.get("hostNetwork"):
        violations.append("W4: hostNetwork is forbidden")
    if pod_spec.get("hostPID"):
        violations.append("W4: hostPID is forbidden")
    if pod_spec.get("hostIPC"):
        violations.append("W4: hostIPC is forbidden")

    pod_ctx = pod_spec.get("securityContext") or {}
    pod_non_root = pod_ctx.get("runAsNonRoot") is True

    for container in _containers(pod_spec):
        name = container.get("name", "<unnamed>")
        image = container.get("image", "")
        if _image_is_latest(image):
            violations.append(
                f"W1: container '{name}' uses unpinned image '{image}' "
                "(use an explicit tag or digest, never :latest)"
            )
        ctx = container.get("securityContext") or {}
        run_as_non_root = ctx.get("runAsNonRoot", pod_non_root)
        run_as_user = ctx.get("runAsUser", pod_ctx.get("runAsUser"))
        if run_as_non_root is not True and run_as_user != 0 and run_as_user is None:
            # runAsNonRoot unset and no explicit non-root user
            violations.append(
                f"W2: container '{name}' may run as root — set runAsNonRoot: true"
            )
        elif run_as_user == 0:
            violations.append(f"W2: container '{name}' runs as UID 0 (root)")
        if ctx.get("privileged") is True:
            violations.append(f"W3: container '{name}' is privileged")
        if ctx.get("allowPrivilegeEscalation") is not False:
            violations.append(
                f"W3: container '{name}' must set allowPrivilegeEscalation: false"
            )
        resources = container.get("resources") or {}
        limits = resources.get("limits") or {}
        if not limits.get("cpu") or not limits.get("memory"):
            violations.append(
                f"W5: container '{name}' must declare cpu and memory limits"
            )
    return violations


def _pod_spec_from_object(obj: dict) -> dict:
    """Extract the pod spec from a Deployment / Pod / StatefulSet / DaemonSet."""
    kind = obj.get("kind", "")
    if kind == "Pod":
        return obj.get("spec", {})
    # Workload controllers nest the pod spec under spec.template.spec
    return obj.get("spec", {}).get("template", {}).get("spec", {})


def handle_admission_review(review: dict) -> dict:
    """Validate an admission.k8s.io/v1 AdmissionReview, return the response."""
    request = review.get("request", {})
    uid = request.get("uid", "")
    obj = request.get("object", {}) or {}
    kind = request.get("kind", {}).get("kind", obj.get("kind", ""))

    violations: list[str] = []
    if kind in ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"):
        violations = validate_pod_spec(_pod_spec_from_object(obj))
    # Unknown kinds are allowed through — the webhook only governs workloads.

    allowed = not violations
    observe_webhook_decision(allowed)
    response: dict = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "response": {
            "uid": uid,
            "allowed": allowed,
        },
    }
    if not allowed:
        response["response"]["status"] = {
            "code": 403,
            "message": "Denied by cspm-drift-sentinel: " + "; ".join(violations),
        }
    return response


def sample_deployment(compliant: bool = True) -> dict:
    """Example Deployment object for docs/tests."""
    container: dict = {
        "name": "app",
        "image": "my-registry.example.com/app:1.4.2" if compliant else "nginx:latest",
        "resources": {
            "limits": {"cpu": "500m", "memory": "512Mi"},
            "requests": {"cpu": "100m", "memory": "128Mi"},
        },
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 10001,
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
        },
    }
    if not compliant:
        container["securityContext"] = {"privileged": True}
        container.pop("resources", None)
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "demo", "namespace": "default"},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "demo"}},
            "template": {
                "metadata": {"labels": {"app": "demo"}},
                "spec": {"containers": [container]},
            },
        },
    }


def admission_review_for(obj: dict, uid: str = "test-uid") -> dict:
    """Wrap an object in an AdmissionReview request (helper for tests/docs)."""
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": uid,
            "kind": {"group": "apps", "version": "v1", "kind": obj.get("kind", "Pod")},
            "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
            "namespace": obj.get("metadata", {}).get("namespace", "default"),
            "operation": "CREATE",
            "object": copy.deepcopy(obj),
        },
    }
