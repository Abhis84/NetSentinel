#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -d ".venv" ]; then
  echo "Creating virtual environment..."
  python3.13 -m venv .venv || python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi
exec .venv/bin/uvicorn backend.main:app --host "${NETSENTINEL_HOST:-127.0.0.1}" --port "${NETSENTINEL_PORT:-8000}" --reload
