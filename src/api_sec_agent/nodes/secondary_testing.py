"""Dual-stage verification engine.

Candidate findings from primary testing are re-examined by an ISOLATED verifier
(an independent, fresh-context LLM — no primary reasoning, no conversation
history) plus ACTIVE HTTP re-probes. Only confirmed findings progress to the
reporting stage.
"""

import logging
import re
import uuid
from typing import Any

import httpx

from langchain_core.messages import HumanMessage, SystemMessage

from src.api_sec_agent.state import AgentState
from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.llm_output import parse_verification
from src.api_sec_agent.models import (
    PrimaryFinding, ProbeSpec, VerificationResult,
)
from src.api_sec_agent.telemetry import log_llm_interaction
from src.api_sec_agent.ui.events import EventType

logger = logging.getLogger(__name__)

VERIFIER_SYSTEM_PROMPT = """You are an independent, skeptical security verifier.

You are given a CANDIDATE finding produced by another analyst, along with ONLY
the raw HTTP evidence for it. Your job is to decide, strictly from that
evidence, whether the finding is a TRUE POSITIVE.

RULES:
- Do NOT trust the primary analyst. Their claim may be wrong.
- A verdict of "confirmed" requires clear evidence IN THE RESPONSE (stack
  trace, leaked internal path, cross-tenant data, reflected injection, etc.).
- 401/403 without credentials is EXPECTED behavior, NOT a vulnerability.
- If the evidence is ambiguous or insufficient, return "needs_more_evidence".
- Be conservative: false negatives are better than false positives.

Return ONLY valid JSON:
{
  "verdict": "confirmed | refuted | needs_more_evidence",
  "confidence": 0.0-1.0,
  "rationale": "short justification based only on the evidence",
  "additional_probes": ["suggested HTTP re-probe to confirm, or empty"]
}
"""

VERIFY_PROMPT = """CANDIDATE FINDING
-----------------
Type: {finding_type}
Severity: {severity}
OWASP: {owasp_category}
Description: {description}
Evidence: {evidence}

CAPTURED REQUEST
----------------
{request_str}

CAPTURED RESPONSE
-----------------
{response_str}

Independently verify this finding against the captured evidence above.
"""


# --------------------------------------------------------------------------- #
# Probe generation (active verification)
# --------------------------------------------------------------------------- #

def _strip_auth(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in ("authorization", "cookie")}


def _tamper_object_id(url: str) -> str:
    """Replace the final numeric id segment with another (e.g. 1) to test BOLA."""
    m = re.search(r"(\D)(\d+)(/?)$", url)
    if m:
        prefix, obj_id, suffix = m.group(1), m.group(2), m.group(3)
        new_id = "1" if obj_id != "1" else "2"
        return f"{prefix}{new_id}{suffix}"
    return url


def build_probes(finding: PrimaryFinding) -> list[ProbeSpec]:
    """Create re-probes tailored to the finding type."""
    probes: list[ProbeSpec] = []
    url = finding.url
    if not url:
        return probes

    finding_type = finding.type

    # 1. Unauthenticated access probe (BOLA/BFLA/broken_authentication).
    if finding_type in (
        "broken_object_level_authorization",
        "broken_function_level_authorization",
        "broken_authentication",
        "excessive_data_exposure",
        "improper_assets_management",
    ):
        probes.append(ProbeSpec(
            method=finding.method or "GET",
            url=url,
            headers=_strip_auth(_extract_headers(finding)),
            expect_status=200,
            description="Access the same resource WITHOUT credentials to check authorization",
        ))

    # 2. Object-id tampering probe (BOLA).
    if finding_type in ("broken_object_level_authorization", "excessive_data_exposure"):
        tampered = _tamper_object_id(url)
        if tampered != url:
            probes.append(ProbeSpec(
                method=finding.method or "GET",
                url=tampered,
                headers=_extract_headers(finding),
                expect_status=200,
                description="Access a DIFFERENT object id to check object-level authorization",
            ))

    # 3. Injection probe.
    if finding_type == "injection":
        probes.append(ProbeSpec(
            method=finding.method or "GET",
            url=url,
            headers=_extract_headers(finding),
            body="{\"input\":\"' OR '1'='1\"}",
            expect_match=r"SQL|syntax|error|trace",
            description="Send an SQL-injection payload and check for error reflection",
        ))

    # 4. Information disclosure / misconfiguration probes.
    if finding_type in ("information_disclosure", "security_misconfiguration"):
        probes.append(ProbeSpec(
            method=finding.method or "GET",
            url=url,
            headers=_strip_auth(_extract_headers(finding)),
            description="Re-request the endpoint and inspect headers/body for leaks",
        ))

    return probes


def _extract_headers(finding: PrimaryFinding) -> dict[str, str]:
    """Best-effort reconstruction of request headers from evidence text."""
    headers: dict[str, str] = {}
    for line in (finding.evidence or "").splitlines():
        line = line.strip()
        if ":" in line and not line.startswith(("HTTP", "Status", "Body")):
            k, _, v = line.partition(":")
            k = k.strip()
            v = v.strip()
            if k and not k.startswith("{"):
                headers[k] = v
    headers.setdefault("User-Agent", "api-sec-agent/0.1.0")
    return headers


# --------------------------------------------------------------------------- #
# Probe execution
# --------------------------------------------------------------------------- #

async def _run_probe(client: httpx.AsyncClient, probe: ProbeSpec) -> dict:
    method = probe.method.lower()
    headers = dict(probe.headers)
    headers.setdefault("Accept", "application/json, */*")
    try:
        if method == "get":
            r = await client.get(probe.url, headers=headers, timeout=15)
        elif method == "post":
            r = await client.post(probe.url, headers=headers, content=probe.body or "{}", timeout=15)
        elif method == "put":
            r = await client.put(probe.url, headers=headers, content=probe.body or "{}", timeout=15)
        elif method == "delete":
            r = await client.delete(probe.url, headers=headers, timeout=15)
        else:
            r = await client.request(method, probe.url, headers=headers, content=probe.body, timeout=15)
        return {"status_code": r.status_code, "body": r.text[:2000], "headers": dict(r.headers)}
    except httpx.RequestError as e:
        return {"status_code": 0, "body": f"probe failed: {e}", "headers": {}}


def _probe_matches(probe: ProbeSpec, result: dict) -> bool:
    if probe.expect_status is not None and result.get("status_code") == probe.expect_status:
        return True
    if probe.expect_match:
        return re.search(probe.expect_match, result.get("body", ""), re.IGNORECASE) is not None
    return False


def _probe_satisfied(probe: ProbeSpec, result: dict) -> bool:
    """A probe 'confirms' if it matched its expectation, or if it returned a
    non-error response (>=200 <400) when we simply wanted to inspect it."""
    if probe.expect_status is not None or probe.expect_match:
        return _probe_matches(probe, result)
    status = result.get("status_code", 0)
    return 200 <= status < 400


# --------------------------------------------------------------------------- #
# Verifier
# --------------------------------------------------------------------------- #

def _format_request(finding: PrimaryFinding) -> str:
    method = finding.method or "GET"
    return f"{method} {finding.url}"


def _format_response(finding: PrimaryFinding) -> str:
    return finding.evidence or "(no evidence captured)"


async def _verify_one(
    llm: Any,
    client: httpx.AsyncClient,
    finding: PrimaryFinding,
    broadcaster: Any | None,
) -> VerificationResult:
    await _emit(broadcaster, EventType.VERIFICATION_STARTED, {
        "id": finding.id, "type": finding.type, "url": finding.url,
    })

    human_prompt = VERIFY_PROMPT.format(
        finding_type=finding.type,
        severity=finding.severity,
        owasp_category=finding.owasp_category,
        description=finding.description,
        evidence=finding.evidence,
        request_str=_format_request(finding),
        response_str=_format_response(finding),
    )

    llm_verdict = None
    llm_confidence = 0.0
    llm_rationale = ""

    try:
        response = await llm.ainvoke([
            SystemMessage(content=VERIFIER_SYSTEM_PROMPT),
            HumanMessage(content=human_prompt),
        ])
        result = parse_verification(response.content)
        log_llm_interaction(
            source="verification.llm", system_prompt=VERIFIER_SYSTEM_PROMPT,
            human_prompt=human_prompt, raw_response=response.content,
            parsed_ok=result.ok,
            error="; ".join(result.warnings) if not result.ok else None,
            canonical_output=result.value.model_dump_json() if result.ok else "",
        )
        if result.ok:
            llm_verdict = result.value.verdict
            llm_confidence = result.value.confidence
            llm_rationale = result.value.rationale
    except Exception as e:
        logger.warning("Verifier LLM call failed for %s: %s", finding.id, e)

    # Active re-probes.
    probes = build_probes(finding)
    probe_evidence: list[str] = []
    probe_confirmed = 0

    for probe in probes:
        result = await _run_probe(client, probe)
        matched = _probe_satisfied(probe, result)
        if matched:
            probe_confirmed += 1
        probe_evidence.append(
            f"[{'OK' if matched else 'NO'}] {probe.method} {probe.url} "
            f"-> {result['status_code']} (expect: {probe.description})"
        )

    # Merge verdict.
    if llm_verdict == "refuted" and probe_confirmed == 0:
        verified = False
        method = "llm"
        confidence = 0.1 + 0.6 * llm_confidence
    elif llm_verdict == "confirmed":
        verified = True
        method = "both" if probe_confirmed else "llm"
        confidence = max(llm_confidence, 0.4 + 0.5 * (probe_confirmed > 0))
    elif probe_confirmed >= 1:
        verified = True
        method = "probe"
        confidence = 0.6 + 0.3 * min(probe_confirmed, 1)
    elif llm_verdict == "needs_more_evidence" or llm_verdict is None:
        verified = False
        method = "llm"
        confidence = 0.2
    else:
        verified = False
        method = "llm"
        confidence = 0.3

    verification = VerificationResult(
        verified=verified,
        confidence=round(min(confidence, 1.0), 2),
        rationale=llm_rationale or "No verifier rationale returned",
        method=method,
        probe_evidence=probe_evidence,
    )

    await _emit(broadcaster, (
        EventType.FINDING_VERIFIED if verified else EventType.FINDING_REFUTED
    ), {
        "id": finding.id, "type": finding.type, "url": finding.url,
        "verified": verified, "confidence": verification.confidence,
        "rationale": verification.rationale,
    })

    return verification


async def _emit(broadcaster: Any, event_type: EventType, data: dict) -> None:
    if broadcaster is not None and hasattr(broadcaster, "send"):
        try:
            await broadcaster.send(event_type, data)
        except Exception:
            logger.debug("Failed to emit event %s", event_type.value)


# --------------------------------------------------------------------------- #
# Node
# --------------------------------------------------------------------------- #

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

            verification = await _verify_one(llm, client, finding, event_broadcaster)

            if verification.verified:
                finding.status = "verified"
                finding.confidence = verification.confidence
                finding.verification = verification
                verified_findings.append(finding.model_dump())
            elif finding.type == "FINDING_NOT_SURE":
                finding.status = "needs_review"
            else:
                finding.status = "false_positive"

            finding.verification = verification
            updated_findings.append(finding.model_dump())
    finally:
        if http_client is None:
            await client.aclose()

    logger.info(
        "Verification complete: %d candidates, %d confirmed, %d refuted",
        len(candidates), len(verified_findings), len(candidates) - len(verified_findings),
    )

    return {
        "primary_findings": updated_findings,
        "verified_findings": verified_findings,
        "status": "report",
    }
