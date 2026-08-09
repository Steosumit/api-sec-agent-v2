#!/bin/sh
set -e

TARGET_URL="${TARGET_URL:-http://localhost:8888}"
MODE="${MODE:-cli}"

if [ "$MODE" = "web" ]; then
    exec /app/.venv/bin/python -m uvicorn src.api_sec_agent.ui.server:app --host 0.0.0.0 --port 8080
else
    exec /app/.venv/bin/python main.py --url "$TARGET_URL"
fi
