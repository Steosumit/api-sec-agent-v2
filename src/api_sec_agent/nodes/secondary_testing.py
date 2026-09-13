"""Dual-stage verification engine (verifier MVP).

Candidate findings from primary testing are re-examined by the ReAct verifier
agent (adversarial LLM + HTTP tools with auth_headers threading). Only findings
with verdict "confirmed" progress to the reporting stage. Candidates run
SEQUENTIALLY — each gets its own isolated verifier: contextualize → command →
tool_call → observe → telemetry.

Status mapping:
  confirmed    → finding.status = "verified"
  rejected     → finding.status = "false_positive"   (positive disproof only)
  inconclusive → finding.status = "needs_review"      (never a silent discard)
"""

import logging
from typing import Any

import httpx

from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.models import PrimaryFinding, VerificationResult
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.ui.events import EventType
from src.api_sec_agent.verifier.run import run_verifier

logger = logging.getLogger(__name__)

_METHOD_LABEL = "tool_loop"


def _confidence_for(verdict: str, turns: int) -> float:
    if verdict == "confirmed":
        # Higher-turn loops that actually probed are more trustworthy.
        return round(min(0.9, 0.6 + 0.05 * turns), 2)
    if verdict == "rejected":
        return 0.7
    return 0.2


def _verification_for(verdict: str, rationale: str, evidence: str, turns: int) -> VerificationResult:
    return VerificationResult(
        verified=verdict == "confirmed",
        verdict=verdict,
        confidence=_confidence_for(verdict, turns),
        rationale=rationale,
        method="tool_loop",
        probe_evidence=[evidence] if evidence else [],
    )


async def _verify_one(
    llm: Any,
    client: httpx.AsyncClient,
    finding: PrimaryFinding,
    state: AgentState,
    broadcaster: Any | None,
) -> tuple[VerificationResult, str]:
    """Return (verification, verdict) where verdict ∈ {confirmed, rejected, inconclusive}."""
    await _emit(broadcaster, EventType.VERIFICATION_STARTED, {
        "id": finding.id, "type": finding.type, "url": finding.url,
    })

    result = await run_verifier(
        candidate=finding,
        target_url=state.get("target_url", ""),
        auth_headers=state.get("auth_headers", {}),
        client=client,
        llm=llm,
        max_turns=8,
        context_history=state.get("context_history", []),
        known_endpoints=[
            f"{e.method.upper()} {e.url}" for e in state.get("discovered_endpoints", [])
        ],
        broadcaster=broadcaster,
    )

    verification = _verification_for(result.verdict, result.rationale, result.evidence, result.turn_count)

    await _emit(broadcaster, (
        EventType.FINDING_VERIFIED if verification.verified else EventType.FINDING_REFUTED
    ), {
        "id": finding.id, "type": finding.type, "url": finding.url,
        "verified": verification.verified, "confidence": verification.confidence,
        "rationale": verification.rationale,
    })

    return verification, result.verdict


async def _emit(broadcaster: Any, event_type: EventType, data: dict) -> None:
    if broadcaster is not None and hasattr(broadcaster, "send"):
        try:
            await broadcaster.send(event_type, data)
        except Exception:
            logger.debug("Failed to emit event %s", event_type.value)


async def secondary_testing_node(
    state: AgentState,
    llm: Any | None = None,
    http_client: httpx.AsyncClient | None = None,
    event_broadcaster: Any | None = None,
) -> dict:
    candidates = state.get("primary_findings", [])
    if not candidates:
        logger.info("No candidate findings to verify")
        return {"verified_findings": [], "status": "report"}

    llm = llm or load_llm("secondary_testing")

    updated_findings: list[dict] = []
    verified_findings: list[dict] = []

    client = http_client or httpx.AsyncClient(verify=False)
    try:
        for candidate in candidates:
            if isinstance(candidate, dict):
                candidate = dict(candidate)
                candidate["verification"] = None
                finding = PrimaryFinding(**candidate)
            else:
                finding = candidate

            verification, verdict = await _verify_one(llm, client, finding, state, event_broadcaster)

            if verdict == "confirmed":
                finding.status = "verified"
                finding.confidence = verification.confidence
                finding.verification = verification
                verified_findings.append(finding.model_dump())
            elif verdict == "rejected":
                finding.status = "false_positive"
            else:
                finding.status = "needs_review"

            finding.verification = verification
            updated_findings.append(finding.model_dump())
    finally:
        if http_client is None:
            await client.aclose()

    logger.info(
        "Verification complete: %d candidates, %d confirmed, %d refuted/inconclusive",
        len(candidates), len(verified_findings), len(candidates) - len(verified_findings),
    )

    await _emit_for_external_consumers(state)

    return {
        "primary_findings": updated_findings,
        "verified_findings": verified_findings,
        "status": "report",
    }


async def _emit_for_external_consumers(state: AgentState) -> None:
    """Fire-and-forget batch emission for downstream consumers (Final CRS).

    Wraps the synchronous `emit_batch` so it can be awaited without changing
    the node's return type. Errors are logged, never raised.
    """
    try:
        from src.api_sec_agent.verifier.batch_emit import emit_batch

        emit_batch(state)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Verifier batch emission failed: %s", exc)