import json
import logging
import uuid
from typing import Any

import httpx
from langchain_core.messages import HumanMessage, SystemMessage

from src.api_sec_agent.state import AgentState
from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.llm_output import parse_step_eval
from src.api_sec_agent.models import (
    FullRequest, FullResponse, PrimaryFinding, StepEvalResult, WorkflowStep,
    PRIMARY_FINDING_TYPES, PRIMARY_OWASP_CATEGORIES,
)
from src.api_sec_agent.prompt_tool import create_prompt_user_tool
from src.api_sec_agent.playwright_mcp import PlaywrightMCPClient
from src.api_sec_agent.nodes.discovery import run_browser_auth
from src.api_sec_agent.telemetry import log_llm_interaction
from src.api_sec_agent.ui.events import EventType

logger = logging.getLogger(__name__)

_FINDING_TYPES_STR = "\n".join(f"- \"{v}\"" for v in PRIMARY_FINDING_TYPES.__args__)
_OWASP_CATEGORIES_STR = "\n".join(f"- \"{v}\"" for v in PRIMARY_OWASP_CATEGORIES.__args__)

PRIMARY_TESTING_AGENT_SYSTEM_PROMPT = """You are an API security analyst. Your job is to identify TRUE POSITIVE security vulnerabilities.

## EXPECTED BEHAVIOR — DO NOT FLAG THESE
- 401 Unauthorized / 403 Forbidden on a request without auth credentials → This is EXPECTED, not a vulnerability
- 400 Bad Request with validation errors → Standard input validation, not a finding (unless it leaks stack traces or SQL)
- Missing Authorization header → Expected to cause 401, not broken authentication
- 404 Not Found → Not a vulnerability
- 405 Method Not Allowed → Not a vulnerability
- Rate limiting / 429 responses → Expected protection, not a finding
- Standard security headers like X-Content-Type-Options: nosniff being present → This is GOOD, not a finding

## REAL VULNERABILITIES — FLAG THESE ONLY
- Stack traces, SQL queries, or internal paths leaked in error responses (information_disclosure)
- CORS allowing all origins (Access-Control-Allow-Origin: *) on authenticated endpoints
- Missing security headers like Strict-Transport-Security on HTTPS responses
- JWT tokens or session identifiers exposed in URL query parameters
- Accessing resources without authorization when credentials ARE provided (broken_object_level_authorization)
- Mass assignment: response echoes back fields that should not be writable
- Excessive data exposure: response includes sensitive fields (passwords, tokens, PII) that aren't needed
- Server-Side Request Forgery indicators
- Injection vulnerabilities reflected in responses

## RULES
- If you are unsure whether something is a vulnerability, use type "FINDING_NOT_SURE" / "CATEGORY_NOT_SURE"
- If nothing is wrong, use type "FINDING_NONE_NOT_VULNERABLE" / "CATEGORY_NONE_NOT_VULNERABLE"
- A 401 or 403 without credentials is NEVER a vulnerability — it means the auth is WORKING
- Be conservative: false negatives are better than false positives
- Description must be 10 words or less

## OUTPUT FORMAT — YOU MUST RETURN VALID JSON ONLY
{{
  "purpose_description": "string - 1 sentence describing the step",
  "state_changes": {{}},
  "security_observations": [
    {{
      "type": "exact_value_below",
      "severity": "exact_value_below",
      "description": "max 10 words",
      "owasp_category": "exact_value_below",
      "evidence": "raw evidence string"
    }}
  ]
}}

ALLOWED type VALUES:
{_FINDING_TYPES_STR}

ALLOWED severity VALUES: "critical", "high", "medium", "low", "info"

ALLOWED owasp_category VALUES:
{_OWASP_CATEGORIES_STR}

Return ONLY valid JSON. No markdown, no code fences, no explanation.
"""


EVAL_PROMPT = """You are an API security analyst. Analyze this API call from a workflow step:

Step {step_index}: {method} {url}
Purpose: {purpose}

=== REQUEST ===
{request_str}

=== RESPONSE ===
{response_str}

Context: {context_str}

Provide:
1. "purpose_description": A concise 1-sentence description of what this step does in the application flow
2. "state_changes": An object describing what changed (e.g., auth_token, user_id). Include extracted tokens, IDs, cookies, or session identifiers. Use empty object if nothing changed.
3. "security_observations": An array of security findings, each with type, severity, description (max 10 words), owasp_category, and evidence."""


# Canonical examples shown to the model so it mimics a clean output shape (prevents format drift).
EVAL_FEW_SHOT_EXAMPLES = """
EXAMPLE 1 (no vulnerability):
{{
  "purpose_description": "Verify the user authentication token",
  "state_changes": {{}},
  "security_observations": [
    {{
      "type": "FINDING_NONE_NOT_VULNERABLE",
      "severity": "info",
      "description": "Request returned 400 input validation error",
      "owasp_category": "CATEGORY_NONE_NOT_VULNERABLE",
      "evidence": "Response body: Given Email is not registered!"
    }}
  ]
}}

EXAMPLE 2 (true positive):
{{
  "purpose_description": "Fetch the user dashboard data",
  "state_changes": {{}},
  "security_observations": [
    {{
      "type": "information_disclosure",
      "severity": "medium",
      "description": "Stack trace leaked in error response",
      "owasp_category": "API9:2023 - Improper Inventory Management",
      "evidence": "java.lang.NullPointerException at com.crapi..."
    }}
  ]
}}

Return ONLY valid JSON matching the exact schema. Use EXACT enum values from the ALLOWED lists — never paraphrase them.
"""


# Internal helper functions
def _dict_to_headers_str(headers: dict[str, str]) -> str:
    return "\n".join(f"  {k}: {v}" for k, v in headers.items())

def _format_request(req: FullRequest) -> str:
    lines = [f"{req.method} {req.url}"]
    if req.headers:
        lines.append("Headers:")
        lines.append(_dict_to_headers_str(req.headers))
    if req.body:
        body_preview = req.body[:2000]
        lines.append(f"Body ({len(req.body)} bytes):")
        lines.append(body_preview[:500])
    return "\n".join(lines)

def _format_response(resp: FullResponse) -> str:
    lines = [f"Status: {resp.status_code}"]
    if resp.headers:
        lines.append("Headers:")
        lines.append(_dict_to_headers_str(resp.headers))
    if resp.body:
        body_preview = resp.body[:2000]
        lines.append(f"Body ({len(resp.body)} bytes):")
        lines.append(body_preview[:500])
    return "\n".join(lines)

# Needs improvement later
def _resolve_username(credentials: dict[str, str]) -> str | None:
    return credentials.get("username") or credentials.get("email")


def _find_login_url(workflow: list[dict], target_url: str) -> str | None:
    for step in workflow:
        purpose = (step.get("purpose") or "").lower()
        url = step.get("url") or ""
        if "login" in purpose or "signin" in purpose or "/login" in url.lower():
            return url
    return f"{target_url.rstrip('/')}/identity/api/auth/login"


async def _try_auth(
    client: httpx.AsyncClient,
    target_url: str,
    prompt_tool: Any,
    credentials: dict[str, str],
    workflow: list[dict] | None = None,
) -> dict[str, str]:
    username = _resolve_username(credentials) or await prompt_tool.ainvoke({"prompt": f"Enter username or email for {target_url}:"})
    password = credentials.get("password") or await prompt_tool.ainvoke({"prompt": "Enter password:"})

    login_url = _find_login_url(workflow or [], target_url)
    auth_endpoints = [
        login_url,
        f"{target_url.rstrip('/')}/identity/api/auth/login",
        f"{target_url.rstrip('/')}/identity/api/auth/verify",
    ]

    for auth_url in auth_endpoints:
        try:
            payload = {"username": username, "password": password}
            r = await client.post(auth_url, json=payload, timeout=10)
            if r.status_code < 400:
                logger.info("Auth successful against %s (status %d)", auth_url, r.status_code)
                try:
                    data = r.json()
                    token = data.get("token") or data.get("access_token") or data.get("jwt") or ""
                    if token:
                        return {"Authorization": f"Bearer {token}"}
                except Exception:
                    pass
                cookie = r.headers.get("set-cookie", "")
                if cookie:
                    return {"Cookie": cookie.split(";")[0]}
                logger.info("Auth returned %d but no token/cookie found — continuing", r.status_code)
                return {}
        except httpx.RequestError as e:
            logger.warning("Auth attempt to %s failed: %s", auth_url, e)

    logger.warning("All auth endpoints failed — continuing without auth")
    return {}


async def _browser_login(
    browser_client: PlaywrightMCPClient,
    llm: Any,
    prompt_tool: Any,
    target_url: str,
    credentials: dict[str, str],
) -> dict[str, str]:
    """Log in (or register + log in) through the browser via the React auth agent.

    Returns a header dict ({"Cookie": ...} or {"Authorization": ...}) reused for raw-HTTP steps.
    """
    try:
        return await run_browser_auth(browser_client, llm, prompt_tool, credentials, target_url)
    except Exception as e:
        logger.warning("Browser login failed: %s — falling back to HTTP auth", e)
        return {}

def _guess_body(step: WorkflowStep, credentials: dict[str, str] | None = None) -> dict:
    """Build a plausible JSON body for a stateful step based on its purpose.

    Falls back to an empty object for steps where we have no strong signal.
    Real credentials (if provided) are used for login/register steps.
    """
    credentials = credentials or {}
    username = _resolve_username(credentials) or "testuser"
    password = credentials.get("password") or "Password123!"

    purpose = (step.purpose or "").lower()
    url = step.url.lower()

    payload: dict[str, Any] = {}

    if "register" in purpose or "signup" in purpose or "/register" in url:
        payload = {"username": username, "email": username, "password": password}
    elif "login" in purpose or "signin" in purpose or "/login" in url:
        payload = {"username": username, "password": password}
    elif "verify" in purpose or "/verify" in url:
        payload = {"email": username}
    elif "vehicle" in url or "car" in url:
        payload = {
            "vin": "1HGCM82633A004352",
            "licensePlate": "TEST123",
            "ownerName": "Test User",
            "model": "Test Model",
        }
    elif "coupon" in url or "discount" in url:
        payload = {"code": "TESTCODE"}
    elif "forum" in url or "post" in purpose or "/post" in url:
        payload = {"title": "Test Post", "content": "Test content", "community": "Test Community"}
    elif "order" in url or "purchase" in purpose:
        payload = {"productId": "1", "quantity": 1}
    else:
        payload = {}

    return payload

async def _send_request(
    client: httpx.AsyncClient,
    step: WorkflowStep,
    auth_headers: dict[str, str],
    credentials: dict[str, str] | None = None,
) -> tuple[FullRequest, FullResponse]:
    method = step.method.lower()
    url = step.url
    headers = dict(auth_headers)
    headers.setdefault("User-Agent", "api-sec-agent/0.1.0")
    headers.setdefault("Accept", "application/json, */*")

    req_body = ""

    try:
        if method == "get":
            r = await client.get(url, headers=headers, timeout=15)
        elif method == "post":
            payload = _guess_body(step, credentials)
            r = await client.post(url, headers=headers, json=payload, timeout=15)
            req_body = json.dumps(payload)
        elif method == "put":
            payload = _guess_body(step, credentials)
            r = await client.put(url, headers=headers, json=payload, timeout=15)
            req_body = json.dumps(payload)
        elif method == "delete":
            r = await client.delete(url, headers=headers, timeout=15)
        elif method == "patch":
            payload = _guess_body(step, credentials)
            r = await client.patch(url, headers=headers, json=payload, timeout=15)
            req_body = json.dumps(payload)
        else:
            r = await client.request(method, url, headers=headers, timeout=15)
    except httpx.RequestError as e:
        req = FullRequest(method=step.method.upper(), url=url, headers=headers, body=req_body)
        resp = FullResponse(status_code=0, headers={}, body=f"Request failed: {e}")
        return req, resp

    try:
        resp_body = r.text
    except Exception:
        resp_body = "(could not decode body)"

    req = FullRequest(method=step.method.upper(), url=url, headers=dict(headers), body=req_body)
    resp = FullResponse(status_code=r.status_code, headers=dict(r.headers), body=resp_body)
    return req, resp

async def _eval_step(
    llm: Any,
    step_index: int,
    step: WorkflowStep,
    req: FullRequest,
    resp: FullResponse,
    context_history: list[str],
) -> tuple[str, dict[str, str], list[PrimaryFinding]]:
    context_str = ""
    if context_history:
        context_str = "=== CONTEXT SO FAR ===\n" + "\n".join(f"  [{i}] {s}" for i, s in enumerate(context_history))

    prompt = EVAL_PROMPT.format(
        step_index=step_index + 1,
        method=step.method,
        url=step.url,
        purpose=step.purpose,
        request_str=_format_request(req),
        response_str=_format_response(resp),
        context_str=context_str,
    )

    system_prompt = PRIMARY_TESTING_AGENT_SYSTEM_PROMPT + EVAL_FEW_SHOT_EXAMPLES

    logger.info("=== LLM PROMPT for step %d ===\n%s", step_index + 1, prompt)

    async def _attempt(human_prompt: str) -> tuple[StepEvalResult | None, str, list[str], bool]:
        response = await llm.ainvoke([
            SystemMessage(content=system_prompt),
            HumanMessage(content=human_prompt),
        ])
        result = parse_step_eval(response.content)
        if result.ok:
            return result.value, response.content, result.warnings, result.salvaged
        return None, response.content, result.warnings, result.salvaged

    result, raw_response, warnings, salvaged = await _attempt(prompt)

    if result is None:
        # Corrective retry: the model drifted from the contract — show a clean skeleton.
        corrective = (
            "Your previous response could not be parsed. Return ONLY valid JSON in this EXACT shape:\n"
            '{"purpose_description": "one sentence", "state_changes": {}, '
            '"security_observations": [{"type": "exact enum value", "severity": "low", '
            '"description": "max 10 words", "owasp_category": "exact enum value", '
            '"evidence": "raw evidence"}]}\n\n'
            "ALLOWED type values:\n" + _FINDING_TYPES_STR + "\n\n"
            "ALLOWED owasp_category values:\n" + _OWASP_CATEGORIES_STR + "\n\n"
            + "STEP TO RE-ANALYZE:\n" + prompt
        )
        result, raw_response, warnings, salvaged = await _attempt(corrective)

    canonical_output = ""
    if result is not None:
        canonical_output = result.model_dump_json()

    log_llm_interaction(
        source="primary.eval", system_prompt=system_prompt,
        human_prompt=prompt, raw_response=raw_response,
        parsed_ok=result is not None,
        error="; ".join(warnings) if result is None else None,
        canonical_output=canonical_output,
    )

    if result is None:
        logger.warning(
            "LLM structured output failed for step %d — using fallback (%s)",
            step_index, "; ".join(warnings),
        )
        return f"Step {step_index + 1}: {step.method} {step.url} — {resp.status_code}", {}, []

    logger.info(
        "=== LLM RESPONSE for step %d (salvaged=%s) ===\npurpose=%s  changes=%s  findings=%d",
        step_index + 1, salvaged, result.purpose_description, result.state_changes,
        len(result.security_observations),
    )

    summary = result.purpose_description or f"{step.method} {step.url} → {resp.status_code}"
    findings = [PrimaryFinding(**obs.model_dump()) for obs in result.security_observations]

    return summary, result.state_changes, findings

#-------------------------------------------------------------------------------------------------------------------------------------------#

_NONE_TYPES = {"FINDING_NONE_NOT_VULNERABLE"}


def _triage_findings(
    findings: list[PrimaryFinding],
    step: WorkflowStep,
    seen: set[str],
) -> list[PrimaryFinding]:
    """Filter sentinel/non-vulnerability findings, dedupe, and assign lifecycle fields."""
    kept: list[PrimaryFinding] = []
    for f in findings:
        if f.type in _NONE_TYPES:
            continue
        if f.status == "":
            f.status = "needs_review" if f.type == "FINDING_NOT_SURE" else "candidate"
        if not f.id:
            f.id = uuid.uuid4().hex[:12]
        if not f.url:
            f.url = step.url
        if not f.method:
            f.method = step.method
        f.confidence = f.confidence or 0.0

        dedupe_key = (f.type, f.url.lower(), f.description.strip().lower()[:80])
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        kept.append(f)
    return kept


async def _emit(broadcaster: Any, event_type: EventType, data: dict) -> None:
    if broadcaster is not None and hasattr(broadcaster, "send"):
        try:
            await broadcaster.send(event_type, data)
        except Exception:
            logger.debug("Failed to emit event %s", event_type.value)


async def primary_testing_node(
    state: AgentState,
    llm: Any | None = None,
    prompt_tool: Any | None = None,
    http_client: httpx.AsyncClient | None = None,
    browser_client: PlaywrightMCPClient | None = None,
    event_broadcaster: Any | None = None,
) -> dict:
    workflow = state.get("workflow_sequence", [])
    if not workflow:
        logger.warning("No workflow sequence to test")
        return {"status": "done"}

    llm = llm or load_llm("primary_testing")
    prompt_tool = prompt_tool or create_prompt_user_tool()
    target_url = state.get("target_url", "")
    credentials = state.get("credentials", {})

    existing_summary_count = len(state.get("context_history", []))
    new_summaries: list[str] = []
    all_findings: list[dict] = list(state.get("primary_findings", []))
    updated_steps: list[dict] = []
    auth_headers: dict[str, str] = {}
    prompted_for_auth = False
    seen: set[str] = set()

    client = http_client or httpx.AsyncClient(verify=False)
    try:
        for i, step_dict in enumerate(workflow):
            step = WorkflowStep(**step_dict)

            await _emit(event_broadcaster, EventType.STEP_EXECUTING, {
                "index": i, "method": step.method, "url": step.url, "purpose": step.purpose,
            })

            logger.info("Executing step %d/%d: %s %s", i + 1, len(workflow), step.method, step.url)

            req, resp = await _send_request(client, step, auth_headers, credentials)

            if resp.status_code == 401 and not prompted_for_auth:
                logger.info("Step %d returned 401 — prompting for credentials", i + 1)
                await _emit(event_broadcaster, EventType.AUTH_ATTEMPT, {"step": i + 1})
                if browser_client is not None:
                    logger.info("Attempting browser-based login")
                    auth_headers = await _browser_login(
                        browser_client, llm, prompt_tool, target_url, credentials,
                    )
                if not auth_headers:
                    logger.info("No browser session — falling back to HTTP auth")
                    auth_headers = await _try_auth(client, target_url, prompt_tool, credentials, workflow)
                prompted_for_auth = True
                if auth_headers:
                    logger.info("Retrying step %d with auth", i + 1)
                    req, resp = await _send_request(client, step, auth_headers, credentials)

            eval_context = list(state.get("context_history", [])) + new_summaries
            summary, extracted, findings = await _eval_step(
                llm, i, step, req, resp, eval_context,
            )

            new_summaries.append(summary)

            kept = _triage_findings(findings, step, seen)
            for f in kept:
                f.request = req
                f.response = resp
                all_findings.append(f.model_dump())
                await _emit(event_broadcaster, EventType.FINDING, {
                    "id": f.id, "type": f.type, "severity": f.severity,
                    "description": f.description, "owasp_category": f.owasp_category,
                    "url": f.url, "method": f.method, "status": f.status,
                })

            updated_step = step_dict.copy()
            updated_step["request"] = req.model_dump()
            updated_step["response"] = resp.model_dump()
            updated_steps.append(updated_step)

            await _emit(event_broadcaster, EventType.STEP_COMPLETE, {
                "index": i, "method": step.method, "url": step.url,
                "status_code": resp.status_code, "findings": len(kept),
            })

            logger.info(
                "Step %d done: %s → %d, %d finding(s), summary: %.60s",
                i + 1, step.url, resp.status_code, len(kept), summary,
            )
    finally:
        if http_client is None:
            await client.aclose()

    logger.info(
        "Primary testing complete: %d steps, %d findings, %d new context entries",
        len(workflow), len(all_findings), len(new_summaries),
    )

    return {
        "workflow_sequence": updated_steps,
        "primary_findings": all_findings,
        "context_history": new_summaries,
        "auth_headers": auth_headers,
        "status": "done",
    }
