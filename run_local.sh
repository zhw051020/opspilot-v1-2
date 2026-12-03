#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export OPSPILOT_JWT_SECRET="${OPSPILOT_JWT_SECRET:-$(python -c 'import secrets; print(secrets.token_urlsafe(48))')}"
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
