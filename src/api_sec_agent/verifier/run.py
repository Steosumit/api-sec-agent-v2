"""Entrypoint — run the per-candidate verifier and return a Verdict."""

import json
import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.models import PrimaryFinding
from src.api_sec_agent.skills import get_skill_index, match_for_finding_detailed
from src.api_sec_agent.telemetry import log_llm_interaction, log_loop_record, log_skill_match
from src.api_sec_agent.ui.events import EventType
from src.api_sec_agent.telemetry.callback import VerificationLoopCallback
from src.api_sec_agent.verifier.graph import build_verifier
from src.api_sec_agent.verifier.state import initial_verifier_state
from src.api_sec_agent.verifier.tools import default_tool_set

logger = logging.getLogger(__name__)


class VerifierRunResult:
    verdict: str
    rationale: str
    evidence: str
    turn_count: int

    def __init__(self, verdict: str, rationale: str, evidence: str, turn_count: int):
        self.verdict = verdict
        self.rationale = rationale
        self.evidence = evidence
        self.turn_count = turn_count

    def __repr__(self) -> str:
        return f"VerifierRunResult(verdict={self.verdict!r}, turns={self.turn_count})"


def _default_deadline_timestamp(seconds: float) -> float:
    return datetime.now(UTC).timestamp() + seconds


def _render_conversation(messages: list[Any], limit: int = 8) -> str:
    """Render the tail of the verifier conversation as plain text evidence."""
    lines: list[str] = []
    for m in messages[-limit:]:
        kind = type(m).__name__
        content = getattr(m, "content", "")
        text = str(content)[:400] if isinstance(content, str) else str(content)
        lines.append(f"[{kind}] {text}")
    return "\n".join(lines)


def _extract_tool_calls(messages: list[Any]) -> list[dict]:
    """Extract the exact tool calls the model issued, paired with their results.

    Each AIMessage carries ``tool_calls`` (ToolCall objects or dicts); each is
    matched to the ToolMessage with the same ``tool_call_id`` for its output.
    """
    tool_outputs: dict[str, Any] = {}
    for m in messages:
        if type(m).__name__ == "ToolMessage":
            tid = getattr(m, "tool_call_id", None)
            if tid is not None:
                tool_outputs[tid] = str(getattr(m, "content", ""))[:2000]
    calls: list[dict] = []
    for m in messages:
        for tc in getattr(m, "tool_calls", None) or []:
            name = getattr(tc, "name", None) or (tc.get("name") if isinstance(tc, dict) else None)
            args = getattr(tc, "args", None) or (tc.get("args") if isinstance(tc, dict) else None)
            tid = getattr(tc, "id", None) or (tc.get("id") if isinstance(tc, dict) else None)
            calls.append({
                "tool": name,
                "args": _clip_dict(args, limit=1500),
                "observation": tool_outputs.get(tid) if tid else None,
            })
    return calls


def _clip_dict(value: Any, limit: int) -> Any:
    """Serialize args compactly, truncating oversized payloads."""
    if value is None:
        return None
    try:
        text = json.dumps(value, default=str)[:limit]
    except (TypeError, ValueError):
        return str(value)[:limit]
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text

# Fallback verifier if the tool call agent gets stuck
# Gives a verdict based on the evidence trail
async def _fallback_verdict(
    llm: Any,
    candidate: PrimaryFinding,
    target_url: str,
    messages: list[Any],
    tool_calls: list[dict] | None = None,
) -> VerifierRunResult:
    """Decide a verdict directly from the evidence trail when the tool loop
    exhausted without the model calling submit_verdict."""
    trail = _render_conversation(messages)
    system = (
        "You are a security verdict adjudicator. A verifier tool-loop probed a "
        "candidate finding but failed to submit a verdict. Decide based ONLY on "
        "the evidence trail below. "
        'Return a single JSON object: {"verdict": "confirmed"|"rejected"|"inconclusive", '
        '"rationale": "one paragraph", "evidence": "key probe results"}.\n'
        'confirmed = the claimed mechanism was actually reproduced; rejected = positive '
        "disproof; otherwise inconclusive."
    )
    user = (
        f"CANDIDATE FINDING\n"
        f"Type: {candidate.type}\n"
        f"Severity: {candidate.severity}\n"
        f"Claim: {candidate.description}\n"
        f"Evidence from primary: {candidate.evidence}\n"
        f"Target: {candidate.method} {candidate.url} on {target_url}\n\n"
        f"VERIFIER PROBE TRAIL (most recent last):\n{trail}\n\n"
        f"Return the JSON verdict object now."
    )
    raw = ""
    try:
        resp = await llm.ainvoke([
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ])
        raw = str(getattr(resp, "content", "") or "")
    except Exception as e:  # noqa: BLE001
        logger.warning("Fallback verdict LLM call failed: %s", e)
        return VerifierRunResult("inconclusive", "fallback adjudication unavailable", "", 0)

    verdict = "inconclusive"
    rationale = ""
    evidence = ""
    try:
        start = raw.find("{")
        end = raw.rfind("}")
        data = json.loads(raw[start : end + 1]) if start != -1 and end > start else {}
        verdict = data.get("verdict", "inconclusive")
        if verdict not in ("confirmed", "rejected", "inconclusive"):
            verdict = "inconclusive"
        rationale = str(data.get("rationale", "") or "")
        evidence = str(data.get("evidence", "") or "")
    except Exception as e:  # noqa: BLE001
        logger.warning("Fallback verdict parse failed: %s", e)

    log_llm_interaction(
        source="verify.fallback_verdict", system_prompt=system, human_prompt=user,
        raw_response=raw, parsed_ok=verdict in ("confirmed", "rejected", "inconclusive"),
        tool_calls=tool_calls,
    )
    return VerifierRunResult(verdict, rationale, evidence, len(messages))


async def run_verifier(
    candidate: PrimaryFinding,
    target_url: str,
    auth_headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None = None,
    llm: Any | None = None,
    max_turns: int = 8,
    deadline: float | None = None,
    context_history: list[str] | None = None,
    known_endpoints: list[str] | None = None,
    broadcaster: Any | None = None,
) -> VerifierRunResult:
    """Verify a single candidate finding via the ReAct tool loop.

    Returns a VerifierRunResult with verdict in
    {confirmed, rejected, inconclusive}. On any structural failure (no model,
    no client, graph error) the result is inconclusive — never reject for a
    lack of reproduction.
    """
    llm = llm or load_llm("secondary_testing")
    close_client = client is None
    client = client or httpx.AsyncClient(verify=False)
    callback = VerificationLoopCallback(candidate.id)

    try:
        tools = default_tool_set(client)
        graph = build_verifier(llm, tools)
        log_loop_record("contextualize", candidate.id,
                        observation=f"candidate type={candidate.type} status={candidate.status}")

        # ── PRE-LLM SKILL GATE — runs exactly once per candidate ───────────
        # The matcher inspects ONLY the candidate's static metadata (type,
        # url, owasp_category, description) against YAML-declared triggers.
        # Tool args and tool observations never enter this call.
        matched_pairs: list[tuple] = []
        try:
            matched_pairs = match_for_finding_detailed(candidate, get_skill_index().all())
            logger.info(
                "Verifier seed skills for %s: %s",
                candidate.id, [s.id for s, _t in matched_pairs],
            )
        except Exception as e:  # noqa: BLE001 — loader must never crash the verifier
            logger.warning("Skill match failed for %s: %s", candidate.id, e)
            matched_pairs = []

        seed_skills = [skill for skill, _trigger in matched_pairs]

        # Emit WS event + persist to JSONL telemetry
        if matched_pairs:
            skill_payload = [
                {"id": s.id, "name": s.name, "trigger": t}
                for s, t in matched_pairs
            ]
            if broadcaster is not None and hasattr(broadcaster, "send"):
                try:
                    await broadcaster.send(EventType.SKILL_MATCHED, {
                        "id": candidate.id,
                        "type": candidate.type,
                        "url": candidate.url,
                        "method": candidate.method,
                        "skills": skill_payload,
                    })
                except Exception:
                    logger.debug("Failed to emit SKILL_MATCHED event")
            log_skill_match(
                finding_id=candidate.id,
                finding_type=candidate.type,
                finding_url=candidate.url or "",
                finding_method=candidate.method or "",
                skills=skill_payload,
            )

        state = initial_verifier_state(
            candidate,
            target_url,
            auth_headers=auth_headers,
            context_history=context_history,
            known_endpoints=known_endpoints,
            max_turns=max_turns,
            deadline=deadline or _default_deadline_timestamp(420.0),
            skills=seed_skills,
        )
        # Main
        result = await graph.ainvoke(state, {"callbacks": [callback]})

        verdict = result.get("verdict")
        if verdict not in ("confirmed", "rejected", "inconclusive"):
            verdict = "inconclusive"

        messages = list(result.get("messages") or [])
        turn_count = int(result.get("turn_count", 0))
        tool_calls = _extract_tool_calls(messages)
        if verdict == "inconclusive" and turn_count > 3 and messages:
            fallback = await _fallback_verdict(llm, candidate, target_url, messages, tool_calls)
            if fallback.verdict != "inconclusive":
                log_loop_record(
                    "finished",
                    candidate.id,
                    observation=f"fallback verdict={fallback.verdict}",
                    extra={
                        "fallback": True,
                        "rationale": fallback.rationale,
                        "evidence": fallback.evidence,
                        "turn_count": fallback.turn_count,
                    },
                )
                return fallback

        log_llm_interaction(
            source="verify.verdict",
            system_prompt="", human_prompt="",
            raw_response=str(result.get("rationale") or ""),
            parsed_ok=True,
            tool_calls=tool_calls,
        )
        return VerifierRunResult(
            verdict=verdict,
            rationale=str(result.get("rationale") or ""),
            evidence=str(result.get("evidence") or ""),
            turn_count=turn_count,
        )
    except Exception as e:
        logger.exception("Verifier run failed for finding %s: %s", candidate.id, e)
        return VerifierRunResult("inconclusive", "", "", 0)
    finally:
        callback.flush()
        if close_client:
            await client.aclose()