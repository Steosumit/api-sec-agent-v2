import json
import logging
from typing import Any

import httpx
from langchain_core.messages import HumanMessage, SystemMessage

from src.api_sec_agent.state import AgentState
from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.models import (
    FullRequest, FullResponse, PrimaryFinding, StepEvalResult, WorkflowStep,
    PRIMARY_FINDING_TYPES, PRIMARY_OWASP_CATEGORIES,
)
from src.api_sec_agent.prompt_tool import create_prompt_user_tool
from src.api_sec_agent.telemetry import log_llm_interaction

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
async def _try_auth(
    client: httpx.AsyncClient,
    target_url: str,
    prompt_tool: Any,
    credentials: dict[str, str],
) -> dict[str, str]:
    email = credentials.get("email") or await prompt_tool.ainvoke({"prompt": f"Enter email for {target_url}:"})
    password = credentials.get("password") or await prompt_tool.ainvoke({"prompt": "Enter password:"})

    auth_endpoints = [
        f"{target_url.rstrip('/')}/identity/api/auth/login",
        f"{target_url.rstrip('/')}/identity/api/auth/verify",
    ]

    for auth_url in auth_endpoints:
        try:
            payload = {"email": email, "password": password}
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

async def _send_request(
    client: httpx.AsyncClient,
    step: WorkflowStep,
    auth_headers: dict[str, str],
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
            r = await client.post(url, headers=headers, json={}, timeout=15)
            req_body = "{}"
        elif method == "put":
            r = await client.put(url, headers=headers, json={}, timeout=15)
            req_body = "{}"
        elif method == "delete":
            r = await client.delete(url, headers=headers, timeout=15)
        elif method == "patch":
            r = await client.patch(url, headers=headers, json={}, timeout=15)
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

    logger.info("=== LLM PROMPT for step %d ===\n%s", step_index + 1, prompt)

    try:
        response = await llm.ainvoke([
            SystemMessage(content=PRIMARY_TESTING_AGENT_SYSTEM_PROMPT),
            HumanMessage(content=prompt),
        ])
        raw = response.content.strip()
        if raw.startswith("```"):
            raw = raw.removeprefix("```").removeprefix("json").strip()
            raw = raw.removesuffix("```").strip()
        start = raw.find("{")
        end = raw.rfind("}")
        if start != -1 and end != -1 and end > start:
            raw = raw[start:end+1]

        data = json.loads(raw)
        for obs in data.get("security_observations", []):
            owa = obs.get("owasp_category", "")
            if owa.startswith("OWASP2021_A"):
                code = owa.split("OWASP2021_A")[-1][:2].strip()
                owa = f"A{code}"
            if owa.startswith("A"):
                code = owa.split(":")[0].split("-")[0].strip()
                code_map = {
                    "A01": "API1:2023 - Broken Object Level Authorization",
                    "A02": "API2:2023 - Broken Authentication",
                    "A03": "API3:2023 - Broken Object Property Level Authorization",
                    "A04": "API4:2023 - Unrestricted Resource Consumption",
                    "A05": "API5:2023 - Broken Function Level Authorization",
                    "A06": "API6:2023 - Unrestricted Access to Sensitive Business Flows",
                    "A07": "API7:2023 - Server Side Request Forgery",
                    "A08": "API8:2023 - Security Misconfiguration",
                    "A09": "API9:2023 - Improper Inventory Management",
                    "A10": "API10:2023 - Unsafe Consumption of APIs",
                }
                obs["owasp_category"] = code_map.get(code, "CATEGORY_NOT_SURE")
            if obs.get("type", "") in (
                "FINDING_INPUT_VALIDATION", "NONE_FINDING", "FINDING_NONE", "none",
            ):
                obs["type"] = "FINDING_NONE_NOT_VULNERABLE"
            sev = obs.get("severity", "info").lower()
            sev = sev if sev in ("critical", "high", "medium", "low", "info") else "info"
            obs["severity"] = sev
        raw = json.dumps(data)

        result = StepEvalResult.model_validate_json(raw)
        log_llm_interaction(
            source="primary.eval", system_prompt=PRIMARY_TESTING_AGENT_SYSTEM_PROMPT,
            human_prompt=prompt, raw_response=response.content, parsed_ok=True,
        )
    except Exception as e:
        logger.exception("LLM structured output failed for step %d — using fallback", step_index)
        raw_resp = response.content if "response" in dir() else ""
        log_llm_interaction(
            source="primary.eval", system_prompt=PRIMARY_TESTING_AGENT_SYSTEM_PROMPT,
            human_prompt=prompt, raw_response=raw_resp, parsed_ok=False, error=str(e),
        )
        return f"Step {step_index + 1}: {step.method} {step.url} — {resp.status_code}", {}, []

    logger.info("=== LLM RESPONSE for step %d ===\npurpose=%s  changes=%s  findings=%d",
                 step_index + 1, result.purpose_description, result.state_changes, len(result.security_observations))

    summary = result.purpose_description or f"{step.method} {step.url} → {resp.status_code}"
    findings = [PrimaryFinding(**obs.model_dump()) for obs in result.security_observations]

    return summary, result.state_changes, findings

#-------------------------------------------------------------------------------------------------------------------------------------------#

async def primary_testing_node(
    state: AgentState,
    llm: Any | None = None,
    prompt_tool: Any | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> dict:
    workflow = state.get("workflow_sequence", [])
    if not workflow:
        logger.warning("No workflow sequence to test")
        return {"status": "done"}

    llm = llm or load_llm()
    prompt_tool = prompt_tool or create_prompt_user_tool()
    target_url = state.get("target_url", "")
    credentials = state.get("credentials", {})

    existing_summary_count = len(state.get("context_history", []))
    new_summaries: list[str] = []
    all_findings: list[dict] = list(state.get("primary_findings", []))
    updated_steps: list[dict] = []
    auth_headers: dict[str, str] = {}
    prompted_for_auth = False

    client = http_client or httpx.AsyncClient(verify=False)
    try:
        for i, step_dict in enumerate(workflow):
            step = WorkflowStep(**step_dict)

            logger.info("Executing step %d/%d: %s %s", i + 1, len(workflow), step.method, step.url)

            req, resp = await _send_request(client, step, auth_headers)

            if resp.status_code == 401 and not prompted_for_auth:
                logger.info("Step %d returned 401 — prompting for credentials", i + 1)
                auth_headers = await _try_auth(client, target_url, prompt_tool, credentials)
                prompted_for_auth = True
                if auth_headers:
                    logger.info("Retrying step %d with auth", i + 1)
                    req, resp = await _send_request(client, step, auth_headers)

            eval_context = list(state.get("context_history", [])) + new_summaries
            summary, extracted, findings = await _eval_step(
                llm, i, step, req, resp, eval_context,
            )

            new_summaries.append(summary)

            for f in findings:
                all_findings.append(f.model_dump())

            updated_step = step_dict.copy()
            updated_step["request"] = req.model_dump()
            updated_step["response"] = resp.model_dump()
            updated_steps.append(updated_step)

            logger.info(
                "Step %d done: %s → %d, %d finding(s), summary: %.60s",
                i + 1, step.url, resp.status_code, len(findings), summary,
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
        "status": "done",
    }
