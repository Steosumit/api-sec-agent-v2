"""Reporting node — builds Markdown + HTML audit reports from verified findings."""

import html
import logging
from datetime import datetime, timezone
from typing import Any

from src.api_sec_agent.state import AgentState
from src.api_sec_agent.models import ConfirmedVulnerability, PrimaryFinding, VerificationResult

logger = logging.getLogger(__name__)

# Severity -> CVSS v3 approximate base score.
SEVERITY_CVSS = {
    "critical": 9.0,
    "high": 7.5,
    "medium": 5.0,
    "low": 3.0,
    "info": 0.0,
}

# Severity -> remediation guidance per OWASP category.
REMEDIATION = {
    "API1": "Enforce object-level authorization on every endpoint; never rely on client-supplied ids.",
    "API2": "Enforce strong authentication: password hashing, MFA, and session invalidation.",
    "API3": "Never trust client-supplied object property names; whitelist writable fields.",
    "API4": "Apply rate limiting, request size limits, and resource quotas.",
    "API5": "Enforce function-level authorization on every business flow, server-side.",
    "API6": "Restrict automated access to sensitive business flows (CAPTCHA, rate limits).",
    "API7": "Validate and restrict outbound URLs; block access to internal networks.",
    "API8": "Harden configuration: disable verbose errors, set security headers, disable defaults.",
    "API9": "Maintain an up-to-date API inventory; expose only documented, managed endpoints.",
    "API10": "Validate and sanitize all data consumed from third-party APIs.",
}


def _owasp_code(owasp_category: str) -> str:
    if owasp_category.startswith("API"):
        return owasp_category.split(":")[0]
    return owasp_category


def _remediation_for(owasp_category: str) -> str:
    return REMEDIATION.get(_owasp_code(owasp_category), "Review and fix the underlying root cause; verify the fix does not break functionality.")


def _build_confirmed(entry: dict) -> ConfirmedVulnerability:
    finding = PrimaryFinding(**entry.get("finding", entry))
    verification = VerificationResult(**entry.get("verification", {"verified": True}))
    return ConfirmedVulnerability(
        finding=finding,
        verification=verification,
        remediation=entry.get("remediation") or _remediation_for(finding.owasp_category),
        cvss=entry.get("cvss", SEVERITY_CVSS.get(finding.severity, 0.0)),
    )


def _exec_summary(confirmed: list[ConfirmedVulnerability], endpoints: int, steps: int) -> str:
    by_sev: dict[str, int] = {}
    for c in confirmed:
        by_sev[c.finding.severity] = by_sev.get(c.finding.severity, 0) + 1
    sev_str = ", ".join(f"{k}: {v}" for k, v in sorted(by_sev.items(), key=lambda x: SEVERITY_CVSS[x[0]], reverse=True)) or "none"
    return (
        f"API Security Assessment\n"
        f"======================\n\n"
        f"**Generated:** {datetime.now(timezone.utc).isoformat()}\n"
        f"**Endpoints discovered:** {endpoints}\n"
        f"**Workflow steps tested:** {steps}\n"
        f"**Confirmed vulnerabilities:** {len(confirmed)}\n"
        f"**Severity breakdown:** {sev_str}\n"
    )


def _finding_md(c: ConfirmedVulnerability, index: int) -> str:
    f = c.finding
    return (
        f"### {index}. {f.type} ({f.severity})\n\n"
        f"- **URL:** `{f.url}`\n"
        f"- **Method:** `{f.method}`\n"
        f"- **OWASP:** {f.owasp_category or 'n/a'}\n"
        f"- **CVSS (approx):** {c.cvss:.1f}\n"
        f"- **Confidence:** {c.verification.confidence:.0%} ({c.verification.verdict}, {c.verification.method})\n\n"
        f"**Description:** {f.description}\n\n"
        f"**Evidence:**\n\n```\n{f.evidence}\n```\n\n"
        f"**Proof of Concept (probes):**\n\n"
        + "\n".join(f"- `{e}`" for e in c.verification.probe_evidence or ["(none)"])
        + "\n\n"
        f"**Rationale:** {c.verification.rationale}\n\n"
        f"**Remediation:** {c.remediation}\n"
    )


def build_markdown(state: AgentState, confirmed: list[ConfirmedVulnerability]) -> str:
    steps = len(state.get("workflow_sequence", []))
    endpoints = len(state.get("discovered_endpoints", []))

    sections = [_exec_summary(confirmed, endpoints, steps)]
    if confirmed:
        sections.append("\n## Confirmed Vulnerabilities\n")
        sections.append("\n".join(_finding_md(c, i + 1) for i, c in enumerate(confirmed)))
    else:
        sections.append("\n## Results\n\nNo vulnerabilities were confirmed.\n")

    return "\n".join(sections)


def _esc(text: str) -> str:
    return html.escape(str(text))


def _finding_html(c: ConfirmedVulnerability, index: int) -> str:
    f = c.finding
    sev_class = {"critical": "sev-critical", "high": "sev-high", "medium": "sev-medium", "low": "sev-low", "info": "sev-info"}.get(f.severity, "sev-info")
    probes = "".join(f"<li><code>{_esc(p)}</code></li>" for p in (c.verification.probe_evidence or ["(none)"]))
    return f"""
<div class="finding {sev_class}">
  <h3><span class="badge">{_esc(f.severity)}</span> {_esc(f.type)}</h3>
  <table>
    <tr><td>URL</td><td><code>{_esc(f.url)}</code></td></tr>
    <tr><td>Method</td><td><code>{_esc(f.method)}</code></td></tr>
    <tr><td>OWASP</td><td>{_esc(f.owasp_category or 'n/a')}</td></tr>
    <tr><td>CVSS (approx)</td><td>{c.cvss:.1f}</td></tr>
    <tr><td>Confidence</td><td>{c.verification.confidence:.0%} ({c.verification.verdict}, {c.verification.method})</td></tr>
  </table>
  <p><strong>Description:</strong> {_esc(f.description)}</p>
  <p><strong>Evidence:</strong></p>
  <pre>{_esc(f.evidence)}</pre>
  <p><strong>Proof of Concept:</strong></p>
  <ul>{probes}</ul>
  <p><strong>Rationale:</strong> {_esc(c.verification.rationale)}</p>
  <p><strong>Remediation:</strong> {_esc(c.remediation)}</p>
</div>
"""


def build_html(state: AgentState, confirmed: list[ConfirmedVulnerability]) -> str:
    steps = len(state.get("workflow_sequence", []))
    endpoints = len(state.get("discovered_endpoints", []))

    findings_html = "".join(_finding_html(c, i + 1) for i, c in enumerate(confirmed))
    if not confirmed:
        findings_html = "<p>No vulnerabilities were confirmed.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>API Security Audit Report</title>
<style>
  body {{ font-family: sans-serif; margin: 2rem; color: #222; }}
  h1 {{ border-bottom: 2px solid #333; padding-bottom: .3rem; }}
  .summary {{ background: #f4f4f4; padding: 1rem; border-radius: 6px; }}
  .finding {{ border: 1px solid #ccc; border-radius: 6px; padding: 1rem; margin: 1rem 0; }}
  .finding h3 {{ margin-top: 0; }}
  table {{ border-collapse: collapse; }}
  td {{ padding: 2px 12px 2px 0; }}
  pre {{ background: #eee; padding: .6rem; overflow-x: auto; border-radius: 4px; }}
  .badge {{ background: #888; color: #fff; padding: 2px 8px; border-radius: 10px; font-size: .8rem; }}
  .sev-critical {{ border-left: 6px solid #c00; }}
  .sev-high {{ border-left: 6px solid #e60; }}
  .sev-medium {{ border-left: 6px solid #ea0; }}
  .sev-low {{ border-left: 6px solid #48a; }}
  .sev-info {{ border-left: 6px solid #6a6; }}
</style>
</head>
<body>
<h1>API Security Audit Report</h1>
<div class="summary">
  <p><strong>Generated:</strong> {datetime.now(timezone.utc).isoformat()}</p>
  <p><strong>Endpoints discovered:</strong> {endpoints}</p>
  <p><strong>Workflow steps tested:</strong> {steps}</p>
  <p><strong>Confirmed vulnerabilities:</strong> {len(confirmed)}</p>
</div>
<h2>Findings</h2>
{findings_html}
</body>
</html>
"""


async def reporting_node(
    state: AgentState,
    event_broadcaster: Any | None = None,
) -> dict:
    verified = state.get("verified_findings", [])
    confirmed = [_build_confirmed(v) for v in verified]

    markdown = build_markdown(state, confirmed)
    html_report = build_html(state, confirmed)

    logger.info("Report generated: %d confirmed vulnerability(ies)", len(confirmed))

    if event_broadcaster is not None and hasattr(event_broadcaster, "send"):
        try:
            from src.api_sec_agent.ui.events import EventType
            await event_broadcaster.send(EventType.REPORT_READY, {
                "confirmed": len(confirmed),
                "html": html_report,
            })
        except Exception:
            logger.debug("Failed to emit report event")

    return {
        "report": markdown,
        "report_html": html_report,
        "status": "done",
    }
