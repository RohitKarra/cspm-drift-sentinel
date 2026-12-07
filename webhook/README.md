# cspm-drift-sentinel — admission webhook
#
# A Validating Admission Webhook that blocks non-compliant workloads at
# runtime, before they can create drift the auditor would have to remediate
# later. It is the "shift-left" half of the project; the FastAPI auditor is
# the "detect drift in the cloud" half.
#
# Policies enforced (see src/cspm/webhook/handler.py):
#   W1  No :latest / untagged images
#   W2  Must not run as root
#   W3  No privileged containers / privilege escalation
#   W4  No host namespaces (hostNetwork / hostPID / hostIPC)
#   W5  CPU + memory limits required
#
# Deploy (kind, on your Mac):
#   ./scripts/generate-webhook-certs.sh
#   kubectl apply -f webhook/manifests/
#
# Test locally without a cluster:
#   pytest tests/test_webhook.py -v
#   # or curl the webhook server directly (plain HTTP in compose):
#   curl -s -X POST localhost:8443/validate -H 'Content-Type: application/json' \
#     -d @examples/admission-review-denied.json
