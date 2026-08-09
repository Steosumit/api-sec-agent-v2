import json
import logging
from datetime import datetime, timezone

from decouple import config
from pydantic import BaseModel

logger = logging.getLogger(__name__)

LLM_TELEMETRY_PATH = config("LLM_TELEMETRY_PATH", default="llm_telemetry.jsonl")
DISCOVERY_RESULTS_PATH = config("DISCOVERY_RESULTS_PATH", default="discovery_results.jsonl")


def _json_default(obj):
    if isinstance(obj, BaseModel):
        return obj.model_dump()
    if isinstance(obj, set):
        return list(obj)
    return str(obj)


def _write_jsonl(record: dict, path: str) -> None:
    try:
        with open(path, "a") as f:
            f.write(json.dumps(record, default=_json_default) + "\n")
    except OSError as e:
        logger.warning("Failed to write telemetry to %s: %s", path, e)


def log_llm_interaction(
    source: str,
    system_prompt: str,
    human_prompt: str,
    raw_response: str,
    parsed_ok: bool,
    error: str | None = None,
    canonical_output: str = "",
):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "system_prompt": system_prompt,
        "human_prompt": human_prompt,
        "raw_response": raw_response,
        "parsed_ok": parsed_ok,
        "error": error,
        "canonical_output": canonical_output,
    }
    _write_jsonl(record, LLM_TELEMETRY_PATH)


def log_discovery_result(result: dict, path: str | None = None) -> dict:
    """Persist a discovery node result dict to a JSONL file and return it unchanged."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **result,
    }
    _write_jsonl(record, path or DISCOVERY_RESULTS_PATH)
    return result
