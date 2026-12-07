#!/usr/bin/env bash
# kind smoke test — run on your Mac (Docker + kind installed there).
# Creates a local cluster, deploys the webhook, and proves a non-compliant
# Deployment is rejected while a compliant one is admitted.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

kind create cluster --name cspm-test --wait 60s
trap 'kind delete cluster --name cspm-test' EXIT

docker build -t cspm-drift-sentinel:local .
kind load docker-image cspm-drift-sentinel:local --name cspm-test

bash scripts/generate-webhook-certs.sh
kubectl apply -f webhook/manifests/ \
  -f webhook/manifests/webhook-configuration.rendered.yaml
kubectl -n cspm rollout status deployment/cspm-webhook --timeout=120s

echo "--- Expect DENIED (latest image, privileged, no limits) ---"
if kubectl apply -f examples/denied-deployment.yaml 2>&1 | grep -qi denied; then
  echo "PASS: non-compliant deployment denied"
else
  echo "FAIL: non-compliant deployment was NOT denied"; exit 1
fi

echo "--- Expect ADMITTED (pinned image, non-root, limits) ---"
kubectl apply -f examples/allowed-deployment.yaml
kubectl delete -f examples/allowed-deployment.yaml
echo "kind smoke test PASSED"
