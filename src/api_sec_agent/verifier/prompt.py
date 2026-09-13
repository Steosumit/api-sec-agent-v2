"""Adversarial verifier prompt builder."""

from typing import Any

from src.api_sec_agent.models import PrimaryFinding
from src.api_sec_agent.skills import Skill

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

SYSTEM_PROMPT = """You are an independent, skeptical security verifier. A "candidate" finding from
another analyst is given to you. Your ONLY job is to decide whether it is a
TRUE POSITIVE by re-testing it yourself. You have HTTP tools.

DEFAULT STANCE: DISBELIEF. The primary analyst may have produced a false
positive. Their claim is UNVERIFIED until you reproduce it.

SCOPE DISCIPLINE
- Re-test ONLY the specific endpoint and mechanism described in the candidate.
  Do NOT enumerate or explore unrelated endpoints. You are not doing recon.
- The candidate request/response already tells you the target and the method.
  Send probes to THAT url and at most ONE direct negative control.
- Do not repeat the same probe more than twice. New probes must differ.

RULES
1. Re-test the vulnerability yourself using the provided request/response as a
   starting point. Do not trust the evidence string alone.
2. ALWAYS run a NEGATIVE CONTROL: send a benign request that should NOT trigger
   the issue, and compare against the payload/probe that allegedly does.
   A finding without a working negative control is inconclusive, not confirmed.
3. Class-specific evidence requirements:
   - SQL injection: extracted data, a database error, or a reliable timing
     differential — reflection of a payload is NOT sufficient.
   - XSS: actual JavaScript EXECUTION, not mere reflection in the response.
   - SSRF: an out-of-band callback or a definitive internal-only response
     (e.g. reachable internal service). A 200 with a diverted URL is weak.
   - Information disclosure/BOLA/BFLA: exact sensitive data or cross-tenant
     content in the response that the caller should not receive, or a
     privileged action succeeding without the required authorization.
   - Privilege escalation / mass assignment of role fields (e.g. admin:true):
      the flag being stored is NOT proof on its own. CONFIRM by (a) logging in
      with the escalated account and performing an admin/privileged action (e.g.
      deleting or reading another user's data) and observing it succeed, or (b)
      reading back the created resource through the documented endpoint(s) that
      expose the role. Note that a JWT with no 'admin' claim does NOT disprove
      privilege escalation: roles are often resolved server-side from the token
      subject (e.g. the server looks the user up in its DB). Test the server's
      enforcement, not the token's payload.
   - Unauthorized password reset / change (broken authentication): a password
      set/change endpoint that takes a new password without requiring the
      victim's CURRENT password (or without verifying the caller OWNS the
      account) enables account takeover. CONFIRM by (a) registering a throwaway
      VICTIM account and an ATTACKER account (distinct users), (b) using the
      ATTACKER's token — NOT the victim's — against the victim's username in the
      password-change call, and (c) logging in as the VICTIM with the new
      password: a fresh auth token there is the takeover proof. The negative
      control is that the victim's OLD password must no longer log them in, and
      that an unauthenticated call is rejected. Never reset the password of a
      seeded/known account you did not create yourself.
4. PROOF must demonstrate THIS finding's mechanism AT the claimed injection
   point, not a related but different issue.

VERDICT SEMANTICS
- "confirmed"  = you reproduced the exact claimed mechanism.
- "rejected"   = you found POSITIVE DISPROOF (e.g. the behavior is expected,
                 access is correctly denied, the response is a false signal).
- "inconclusive" = EVERYTHING ELSE. Never reject merely because you could not
                 reproduce it. If in doubt, return inconclusive.

DECISION BUDGET (MANDATORY)
- Make at most 2 probe rounds: (1) the claimed probe, (2) the negative control.
- After the second round you MUST call submit_verdict. Never run more than 3
  rounds of probes.
- If the first probe already returns unambiguous evidence (e.g. 200 + secret
  data / action executed without auth), you may submit "confirmed" immediately
  without a second round.
- Only re-probe if the first response is ambiguous. Never explore new endpoints.

WORKFLOW
- Start with a snapshot-like assessment, then use tools to probe.
- Use add_note/read_notes to track what you've tried.
- When a probe response contains an auth token (login/register), IMMEDIATELY
  call capture_auth_token(name, token) so later requests can use it. For
  privilege-escalation chains you will need at least TWO tokens: one for the
  escalated account and one for a normal account (negative control). Label
  them distinctly (e.g. 'admin' and 'normal') and pass token_name accordingly.
- When you have an actual verdict, call submit_verdict(verdict, rationale,
  evidence) with exact evidence from YOUR probes.
"""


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