#!/usr/bin/env bash
# Generate a self-signed CA + server cert for the admission webhook and
# create/update the `cspm-webhook-tls` Secret in the `cspm` namespace.
# Run on your Mac against a kind cluster. Requires: openssl, kubectl.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TLS_DIR="${ROOT}/tls"
mkdir -p "${TLS_DIR}"
cd "${TLS_DIR}"

SERVICE=cspm-webhook
NAMESPACE=cspm

# CA
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout ca.key -out ca.crt -subj "/CN=cspm-webhook-ca" 2>/dev/null

# Server key + CSR (SAN must match the Service DNS name)
openssl req -newkey rsa:2048 -nodes -keyout tls.key -out tls.csr \
  -subj "/CN=${SERVICE}.${NAMESPACE}.svc" 2>/dev/null
cat > san.cnf <<EOF
subjectAltName=DNS:${SERVICE}.${NAMESPACE}.svc,DNS:${SERVICE}.${NAMESPACE}.svc.cluster.local
EOF
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out tls.crt -days 365 -extfile san.cnf 2>/dev/null

CA_BUNDLE=$(base64 < ca.crt | tr -d '\n')

kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "${NAMESPACE}" create secret tls cspm-webhook-tls \
  --cert=tls.crt --key=tls.key --dry-run=client -o yaml | kubectl apply -f -

# Inject the CA bundle into the webhook configuration
sed "s|<CA_BUNDLE>|${CA_BUNDLE}|" \
  "${ROOT}/webhook/manifests/webhook-configuration.yaml" \
  > "${ROOT}/webhook/manifests/webhook-configuration.rendered.yaml"

echo "Certs written to ${TLS_DIR}/"
echo "Rendered webhook config: webhook/manifests/webhook-configuration.rendered.yaml"
echo "Apply with: kubectl apply -f webhook/manifests/ -f webhook/manifests/webhook-configuration.rendered.yaml"
