"""Read-only REST API for the pipeline's JSONL telemetry files.

Powers the dashboard's "LLM calls" and "Tool calls" tabs. The reading logic is
ported from the standalone ``dashboard.py`` so both UIs share semantics — this
module only adds tail/cursor slicing on top.

Sources:
  - ``llm``         → llm_telemetry.jsonl      (every LLM interaction, all nodes)
  - ``verify_loop`` → verify_loop_telemetry.jsonl (ReAct verifier phases)
  - ``discovery``   → discovery_results.jsonl  (discovery node result snapshots)
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query

from src.api_sec_agent.telemetry import (
    DISCOVERY_TELEMETRY_FILE,
    LLM_TELEMETRY_FILE,
    LOOP_TELEMETRY_FILE,
    SKILL_MATCH_TELEMETRY_FILE,
)

logger = logging.getLogger(__name__)

# Repo root — src/api_sec_agent/ui/telemetry_api.py → parents[3]
_REPO_ROOT = Path(__file__).resolve().parents[3]

SOURCES: dict[str, dict[str, str]] = {
    "llm": {"file": LLM_TELEMETRY_FILE, "label": "LLM Calls"},
    "verify_loop": {"file": LOOP_TELEMETRY_FILE, "label": "Verify Loop"},
    "discovery": {"file": DISCOVERY_TELEMETRY_FILE, "label": "Discovery Results"},
    "skill_matches": {"file": SKILL_MATCH_TELEMETRY_FILE, "label": "Skill Matches"},
}

router = APIRouter(prefix="/api/telemetry", tags=["telemetry"])


def _resolve(file_path: str) -> Path:
    """Resolve a telemetry path that may be relative to the repo root or CWD."""
    p = Path(file_path)
    if p.is_absolute():
        return p
    cwd_candidate = Path.cwd() / p
    if cwd_candidate.exists():
        return cwd_candidate
    return _REPO_ROOT / p


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                    if isinstance(record, dict):
                        rows.append(record)
                except json.JSONDecodeError:
                    continue
    except OSError as exc:
        logger.warning("Failed to read telemetry file %s: %s", path, exc)
    return rows


def _dedup(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop byte-identical records while preserving order."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for r in rows:
        key = json.dumps(r, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def load_source(source: str) -> list[dict[str, Any]]:
    src = SOURCES.get(source)
    if src is None:
        return []
    return _dedup(_read_jsonl(_resolve(src["file"])))


@router.get("")
async def telemetry_overview() -> dict[str, Any]:
    """List available telemetry sources and their record counts."""
    return {
        "sources": {
            sid: {"label": src["label"], "count": len(load_source(sid))}
            for sid, src in SOURCES.items()
        }
    }


@router.get("/{source}")
async def get_telemetry(
    source: str,
    tail: int = Query(default=200, ge=1, le=2000),
    after: str | None = Query(default=None, description="ISO-8601 cursor — only records newer than this timestamp"),
) -> dict[str, Any]:
    """Return the newest ``tail`` records for a telemetry source.

    Records are returned in chronological order (oldest → newest). Pass
    ``after`` (the last timestamp the caller has seen) to fetch only the delta.
    """
    if source not in SOURCES:
        raise HTTPException(status_code=404, detail=f"unknown telemetry source: {source}")

    rows = load_source(source)
    if after:
        rows = [r for r in rows if str(r.get("timestamp", "")) > after]

    return {
        "source": source,
        "count": len(rows),
        "records": rows[-tail:],
    }
