import json
import logging
from datetime import datetime, timezone

from decouple import config
from pydantic import BaseModel

logger = logging.getLogger(__name__)

from pathlib import Path

LLM_TELEMETRY_PATH = config("LLM_TELEMETRY_PATH", default=".")
DISCOVERY_RESULTS_PATH = config("DISCOVERY_RESULTS_PATH", default=".")
LOOP_TELEMETRY_PATH = config("LOOP_TELEMETRY_PATH", default=".")
SEQUENCING_TELEMETRY_PATH = config("SEQUENCING_TELEMETRY_PATH", default=".")
PRIMARY_FINDINGS_PATH = config("PRIMARY_FINDINGS_PATH", default=".")

LLM_TELEMETRY_FILE = str(Path(LLM_TELEMETRY_PATH) / "llm_telemetry.jsonl")
SEQUENCING_TELEMETRY_PATH = str(Path(LLM_TELEMETRY_PATH) / "sequencing_telemetry.jsonl")
DISCOVERY_TELEMETRY_FILE = str(Path(DISCOVERY_RESULTS_PATH) / "discovery_results.jsonl")
LOOP_TELEMETRY_FILE = str(Path(LOOP_TELEMETRY_PATH) / "verify_loop_telemetry.jsonl")
SKILL_MATCH_TELEMETRY_FILE = str(Path(LOOP_TELEMETRY_PATH) / "skill_matches.jsonl")
PRIMARY_FINDINGS_TELEMETRY_FILE = str(Path(PRIMARY_FINDINGS_PATH) / "primary_findings.jsonl")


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
    tool_calls: list | None = None,
    turn: int | None = None,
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
        "tool_calls": tool_calls,
        "turn": turn,
    }
    _write_jsonl(record, LLM_TELEMETRY_FILE)


def log_primary_findings(primary_findings: list[dict], path: str | None = None) -> None:
    """Append the pipeline run's primary findings to primary_findings.jsonl."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "primary.findings",
        "count": len(primary_findings),
        "primary_findings": primary_findings,
    }
    _write_jsonl(record, path or PRIMARY_FINDINGS_TELEMETRY_FILE)


def log_discovery_result(result: dict, path: str | None = None) -> dict:
    """Persist a discovery node result dict to a JSONL file and return it unchanged."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **result,
    }
    _write_jsonl(record, path or DISCOVERY_TELEMETRY_FILE)
    return result


def log_loop_record(
    phase: str,
    finding_id: str,
    tool: str | None = None,
    args: dict | None = None,
    observation: str | None = None,
    ms: float | None = None,
    extra: dict | None = None,
) -> None:
    """Append one stage of a ReAct verification loop to the loop telemetry file.

    phase ∈ {contextualize, command, tool_call, observe, verdict}
    """
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "phase": phase,
        "finding_id": finding_id,
        "tool": tool,
        "args": args,
        "observation": observation,
        "ms": ms,
        **(extra or {}),
    }
    _write_jsonl(record, LOOP_TELEMETRY_FILE)


def log_skill_match(
    finding_id: str,
    finding_type: str,
    skills: list[dict],
    finding_url: str | None = None,
    finding_method: str | None = None,
) -> None:
    """Append a skill-match record to the skill matches telemetry file.

    ``skills`` is a list of ``{id, name, trigger}`` dicts — one per matched skill.
    """
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "finding_id": finding_id,
        "finding_type": finding_type,
        "skills": skills,
        "candidate_url": finding_url,
    }
    _write_jsonl(record, SKILL_MATCH_TELEMETRY_FILE)

def log_workflow_sequence(workflow_sequence: list[dict]) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "sequencing.workflow",
        "workflow_sequence": workflow_sequence,
    }

    _write_jsonl(record, LLM_TELEMETRY_FILE)


def log_primary_findings(primary_findings: list[dict], path: str | None = None) -> None:
    """Append the pipeline run's primary findings to primary_findings.jsonl."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "primary.findings",
        "count": len(primary_findings),
        "primary_findings": primary_findings,
    }
    _write_jsonl(record, path or PRIMARY_FINDINGS_TELEMETRY_FILE)
