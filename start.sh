#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 scripts/configure.py
if [ "${1:-}" = "--docker" ]; then
    exec docker compose up -d --build --wait
fi
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
(cd frontend && npm ci && npm run build)
exec .venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 3000 --no-access-log
