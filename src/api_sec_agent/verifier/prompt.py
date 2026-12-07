"""Adversarial verifier prompt builder."""

from typing import Any

from src.api_sec_agent.models import PrimaryFinding
from src.api_sec_agent.skills import Skill
from src.api_sec_agent.core.prompt_loader import get_prompt

from decouple import config

def _coerce_context_item(item: Any) -> str:
    """Flatten a context entry to text.

    The ``context_history`` channel uses langgraph's ``add_messages`` reducer,
    so entries may be raw strings OR chat message objects (HumanMessage, etc.).
    """
    if isinstance(item, str):
        return item
    content = getattr(item, "content", None)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text", "")))
        if parts:
            return " ".join(parts)
    return str(item)

SYSTEM_PROMPT = get_prompt("verifier", "system")


def _render_request(finding: PrimaryFinding) -> str:
    req = finding.request
    if req is None:
        method = finding.method or "GET"
        return f"{method} {finding.url}"
    lines = [f"{req.method} {req.url}"]
    if req.headers:
        lines.append("Headers:")
        lines.extend(f"  {k}: {v}" for k, v in req.headers.items())
    if req.body:
        lines.append(f"Body: {req.body[:2000]}")
    return "\n".join(lines)


def _render_response(finding: PrimaryFinding) -> str:
    resp = finding.response
    if resp is None:
        return finding.evidence or "(no response captured)"
    lines = [f"Status: {resp.status_code}"]
    if resp.headers:
        lines.append("Headers:")
        lines.extend(f"  {k}: {v}" for k, v in resp.headers.items())
    if resp.body:
        lines.append(f"Body ({len(resp.body)} bytes): {resp.body[:2000]}")
    return "\n".join(lines)


SKILL_PER_BODY_BUDGET = config("VERIFIER_SKILL_BODY_BUDGET", default=3000, cast=int)  # cast is needed as by default config returns str


def _render_skills_block(skills: list[Skill]) -> str:
    """Render a ``RELEVANT SKILL GUIDANCE`` section for the user message.

    Each skill body is clipped to ``SKILL_PER_BODY_BUDGET`` chars. Returns an
    empty string when no skills are supplied so the caller can append it
    unconditionally.
    """
    if not skills:
        return ""
    parts = [
        "\nRELEVANT SKILL GUIDANCE",
        "Skill guides below were matched from the candidate's metadata.",
        "Use them as authoritative references for methodology, payloads, "
        "bypasses, and proof.\n",
    ]
    for s in skills:
        body = s.body
        if len(body) > SKILL_PER_BODY_BUDGET:
            body = body[:SKILL_PER_BODY_BUDGET] + (
                f"\n...[TRUNCATED {len(s.body) - SKILL_PER_BODY_BUDGET} BYTES]..."
            )
        parts.append(f"### skill: {s.id} — {s.name}\n\n{body}\n")
    return "\n".join(parts)


def build_verifier_messages(
    candidate: PrimaryFinding,
    target_url: str,
    auth_headers: dict[str, str],
    context_history: list[str] | None = None,
    known_endpoints: list[str] | None = None,
    *,
    skills: list[Skill],
) -> tuple[str, str]:
    """Return (system, user) message pair for the verifier LLM.

    ``skills`` is keyword-only and REQUIRED — no default, no fallback. The
    caller MUST pre-resolve skills via ``match_for_finding`` (the pre-LLM gate
    in ``run_verifier``). This function never calls the matcher: tool args
    and tool observations are not in scope here. Forgetting the arg raises
    ``TypeError`` at call time.
    """
    auth_state = "authenticated" if auth_headers else "NOT authenticated"
    context_block = ""
    if context_history:
        context_block = (
            "\nPRIMARY CONTEXT (prior workflow steps):\n"
            + "\n".join(f"  - {_coerce_context_item(s)[:300]}" for s in context_history[-5:])
        )

    endpoints_block = ""
    if known_endpoints:
        endpoints_block = (
            "\nDISCOVERED TARGET ENDPOINTS (from discovery phase — use these to "
            "find the privileged action or read-back that proves/refutes the "
            "candidate):\n"
            + "\n".join(f"  - {_coerce_context_item(e)[:300]}" for e in known_endpoints[-25:])
        )

    skills_block = _render_skills_block(skills)

    pill = (
        f"CANDIDATE FINDING\n"
        f"-----------------\n"
        f"Type: {candidate.type}\n"
        f"Severity: {candidate.severity}\n"
        f"OWASP: {candidate.owasp_category}\n"
        f"Description: {candidate.description}\n"
        f"Status: {candidate.status}\n"
        f"Target: {target_url} ({auth_state})"
        f"{context_block}"
        f"{endpoints_block}\n\n"
        f"CAPTURED REQUEST\n"
        f"----------------\n{_render_request(candidate)}\n\n"
        f"CAPTURED RESPONSE\n"
        f"-----------------\n{_render_response(candidate)}\n"
        f"{skills_block}"
    )
    task = (
        "Independently verify this candidate finding. Re-test it using your "
        "tools, run negative controls, and call submit_verdict with an exact "
        "verdict and evidence from YOUR probes.\n\n" + pill
    )
    return (SYSTEM_PROMPT, task)