import argparse
import asyncio
import logging
import os

from src.api_sec_agent.graph import create_graph
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.telemetry import log_primary_findings

logger = logging.getLogger(__name__)


async def run_pipeline(target_url: str, credentials: dict[str, str]):
    print(f"Starting API Security Agent on: {target_url}")

    graph = create_graph()

    mode = os.environ.get("MODE", "cli").strip().lower()
    if mode != "ui":
        try:
            from src.api_sec_agent.ui import start_http_server_in_thread

            start_http_server_in_thread()
        except Exception as exc:  # noqa: BLE001
            logging.getLogger(__name__).warning(
                "Could not start background HTTP server (continuing without it): %s", exc
            )

    initial_state: AgentState = {
        "target_url": target_url,
        "credentials": credentials,
        "discovered_endpoints": [],
        "skipped_endpoints": [],
        "workflow_sequence": [],
        "context_history": [],
        "primary_findings": [],
        "test_results": [],
        "report": "",
        "status": "discovery",
        "error": None,
    }

    result = await graph.ainvoke(initial_state)

    eps = result["discovered_endpoints"]
    workflow = result["workflow_sequence"]
    findings = result["primary_findings"]
    verified = result.get("verified_findings", [])
    report = result.get("report", "")

    log_primary_findings(findings)

    print("\n--- Pipeline Complete ---")
    print(f"Discovered {len(eps)} endpoints")
    for ep in eps:
        print(f"  {ep.method} {ep.url} - {ep.purpose}")

    print(f"\n--- Approved Workflow ({len(workflow)} steps) ---")
    for i, step in enumerate(workflow, 1):
        status = step.get("response", {}).get("status_code", "")
        status_str = f" \u2192 {status}" if status else ""
        print(f"  {i}. [{step['method']}] {step['url']}{status_str}  \u2014  {step['purpose']}")

    print(f"\n--- Primary Analysis Findings ({len(findings)}) ---")
    for f in findings:
        print(f"  [{f['severity'].upper()}] {f['type']}")
        print(f"    {f['description']}")
        if f.get("owasp_category"):
            print(f"    OWASP: {f['owasp_category']}")

    print(f"\n--- Verified Findings ({len(verified)}) ---")
    for v in verified:
        vf = v.get("verification") or {}
        v_ok = vf.get("verified", False)
        verdict = vf.get("verdict") or v.get("status")
        status = "CONFIRMED" if v_ok else ("FALSE POSITIVE" if verdict == "false_positive" else "NEEDS REVIEW")
        print(f"  [{status}] {v['type']}  (confidence {vf.get('confidence', '?')})")
        print(f"    {v['url']}")
        print(f"    {vf.get('rationale', '')}")

    confirmed = [v for v in verified if (v.get("verification") or {}).get("verified")]
    print(f"\n--- Markdown report ready ({len(confirmed)} confirmed) ---")
    if report:
        print(report[:1200])

def main():
    parser = argparse.ArgumentParser(description="API Security Agent")
    parser.add_argument("--url", type=str, default="http://localhost:8888", help="Target URL")
    parser.add_argument("--username", type=str, default="", help="Login username or email")
    parser.add_argument("--password", type=str, default="", help="Login password")
    args = parser.parse_args()

    credentials: dict[str, str] = {}
    if args.username:
        credentials["username"] = args.username
    if args.password:
        credentials["password"] = args.password

    asyncio.run(run_pipeline(args.url, credentials))


if __name__ == "__main__":
    main()