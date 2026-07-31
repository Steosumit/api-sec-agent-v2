#!/bin/sh
set -e

TARGET_URL="${TARGET_URL:-http://localhost:8888}"

exec /app/.venv/bin/python main.py --url "$TARGET_URL"
