#!/usr/bin/env bash
# Local run (no Docker): start the API + webhook servers from the repo venv.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
.venv/bin/pip install -q -r requirements.txt -r requirements-dev.txt
export PYTHONPATH="${ROOT}/src:${PYTHONPATH}"

echo "Starting API on :8000 and webhook on :8443 (plain HTTP, local only)…"
.venv/bin/uvicorn cspm.app.main:app --host 0.0.0.0 --port 8000 &
API_PID=$!
.venv/bin/uvicorn cspm.webhook.server:app --host 0.0.0.0 --port 8443 &
WEBHOOK_PID=$!
trap 'kill ${API_PID} ${WEBHOOK_PID}' EXIT
wait
