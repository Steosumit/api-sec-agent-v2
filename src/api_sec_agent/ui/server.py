from __future__ import annotations

import asyncio
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from decouple import config
from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.staticfiles import StaticFiles
from langgraph.prebuilt import create_react_agent

from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.models import EndpointInfo
from src.api_sec_agent.nodes.discovery import (
    EXPLORATION_SYSTEM_PROMPT,
    MAX_EXPLORATION_STEPS,
    _deduplicate,
    _handle_login,
    _make_discovery_result,
    compile_endpoints,
)
from src.api_sec_agent.nodes.fuzzing import (
    discover_endpoints,
    nuclei_available,
    run_nuclei,
)
from src.api_sec_agent.nodes.primary_testing import primary_testing_node
from src.api_sec_agent.nodes.reporting import reporting_node
from src.api_sec_agent.nodes.secondary_testing import secondary_testing_node
from src.api_sec_agent.nodes.sequencing import (
    _deduce_sequences,
    _get_user_choice,
    _sequences_display,
)
from src.api_sec_agent.playwright_mcp import PlaywrightMCPClient
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.ui.events import (
    EventBroadcaster,
    EventType,
    WebSocketBroadcaster,
)
from src.api_sec_agent.ui.prompt_channel import create_ws_prompt_tool
from src.api_sec_agent.ui.telemetry_api import router as telemetry_router
from src.api_sec_agent.verifier.batch_emit import get_batch_store
from src.api_sec_agent.verifier.models import AgentVerdictBatch

logger = logging.getLogger(__name__)

# Vite build output — the dashboard frontend. Built from src/api_sec_agent/ui/web.
DIST_DIR = Path(__file__).parent / "web" / "dist"

app = FastAPI(title="API Security Agent", version="0.1.0")
app.include_router(telemetry_router)


# ---------------------------------------------------------------------------
# External integration routes — let the Final CRS adapter pull / push
# completed verifier batches. Auth is a shared bearer token from env
# (`API_SEC_AGENT_API_TOKEN`). When the env var is unset we allow requests
# (dev mode) — same posture as the existing bearer dep on the Final CRS API.
# ---------------------------------------------------------------------------


def _verifier_bearer_token() -> str:
    return os.environ.get("API_SEC_AGENT_API_TOKEN", "").strip()


def require_verifier_bearer(authorization: str | None = Header(default=None)) -> None:
    expected_token = _verifier_bearer_token()
    if not expected_token:
        return
    if not authorization or authorization != f"Bearer {expected_token}":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="authentication required",
        )


@app.get("/api/verifier/last_batch", dependencies=[Depends(require_verifier_bearer)])
async def last_batch(since: float | None = None) -> dict[str, Any]:
    """Return the most recent verifier batch(es).

    Query: `since` — epoch seconds. When set, returns all batches emitted at
    or after this timestamp; when absent, returns just the single most recent
    batch. Always returns `{"batches": [...]}`; `batches` is empty when the
    store has no data.
    """
    batches = [b.model_dump(mode="json") for b in get_batch_store().latest(since=since)]
    return {"batches": batches}


@app.post("/api/verifier/batch", dependencies=[Depends(require_verifier_bearer)])
async def post_batch(batch: AgentVerdictBatch) -> dict[str, Any]:
    """Let the adapter push a batch discovered out-of-band (CLI mode).

    Idempotent on `scan_id` — re-posts are accepted but the latest copy is kept.
    """
    get_batch_store().add(batch)
    return {"status": "accepted", "scan_id": batch.scan_id, "findings": len(batch.findings)}


@app.post("/api/verifier/notify", dependencies=[Depends(require_verifier_bearer)])
async def notify(batch: AgentVerdictBatch) -> dict[str, Any]:
    """Webhook target — adapter pushes the batch here on every poll cycle that
    yields new data. Same semantics as `POST /api/verifier/batch`; kept as a
    separate route so operators can wire webhooks to a unique path.
    """
    get_batch_store().add(batch)
    return {"status": "received", "scan_id": batch.scan_id, "findings": len(batch.findings)}


@app.websocket("/ws/pipeline")
async def pipeline_ws(ws: WebSocket):
    await ws.accept()
    broadcaster = WebSocketBroadcaster(ws)

    try:
        while True:
            raw = await ws.receive_json()
            action = raw.get("action")

            if action == "start":
                target_url = raw.get("target_url", "http://localhost:8888")
                credentials = raw.get("credentials", {})
                asyncio.create_task(
                    _run_pipeline(broadcaster, target_url, credentials)
                )

            elif action == "prompt_response":
                prompt_id = raw.get("id", "")
                answer = raw.get("answer", "")
                broadcaster.resolve_prompt(prompt_id, answer)

    except WebSocketDisconnect:
        logger.info("Client disconnected")
    except Exception as e:
        logger.error("WebSocket error: %s", e)


async def _run_pipeline(
    broadcaster: EventBroadcaster,
    target_url: str,
    credentials: dict[str, str],
) -> None:
    start_time = datetime.now(UTC)

    await broadcaster.send(EventType.PIPELINE_STARTED, {
        "target_url": target_url,
        "timestamp": start_time.isoformat(),
    })

    try:
        state: AgentState = {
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

        llm = load_llm("discovery")
        testing_llm = load_llm("primary_testing")
        verifier_llm = load_llm("secondary_testing")
        prompt_tool = create_ws_prompt_tool(broadcaster)
        client = PlaywrightMCPClient()
        await client.start()

        try:
            await _run_discovery(state, client, llm, prompt_tool, broadcaster, target_url, credentials)
            if state["status"] != "sequencing":
                await broadcaster.send(EventType.PIPELINE_COMPLETE, {
                    "error": "No endpoints discovered",
                })
                return

            await _run_sequencing(state, llm, prompt_tool, broadcaster, target_url)
            if state["status"] != "primary":
                await broadcaster.send(EventType.PIPELINE_COMPLETE, {
                    "error": "No workflow selected",
                })
                return

            await _run_primary_testing(state, testing_llm, prompt_tool, broadcaster, target_url, credentials, client)

            await _run_verification(state, verifier_llm, broadcaster)
            await _run_reporting(state, broadcaster)

        finally:
            await client.stop()

    except Exception as e:
        logger.error("Pipeline error: %s", e, exc_info=True)
        await broadcaster.send(EventType.ERROR, {"message": str(e)})

    elapsed = (datetime.now(UTC) - start_time).total_seconds()
    await broadcaster.send(EventType.PIPELINE_COMPLETE, {
        "endpoints": len(state.get("discovered_endpoints", [])),
        "findings": len(state.get("primary_findings", [])),
        "verified": len(state.get("verified_findings", [])),
        "duration": f"{elapsed:.1f}s",
    })


# ══════════════════════════════════════════════════════════════
# Discovery phase — extracted from discovery_node for event emission
# ══════════════════════════════════════════════════════════════

async def _run_discovery(
    state: AgentState,
    client: PlaywrightMCPClient,
    llm: Any,
    prompt_tool: Any,
    broadcaster: EventBroadcaster,
    target_url: str,
    credentials: dict[str, str],
) -> None:
    await broadcaster.send(EventType.NODE_STARTED, {"node": "discovery"})

    skipped_endpoints: list[EndpointInfo] = []
    fuzzed_endpoints: list[EndpointInfo] = []
    nuclei_endpoints: list[EndpointInfo] = []
    browser_endpoints: list[EndpointInfo] = []

    # Phase 1: ffuf
    wordlist_path = config("WORDLIST_PATH", default="")
    if wordlist_path:
        await broadcaster.send(EventType.FFUF_STARTED, {"wordlist": wordlist_path})
        fuzzed_endpoints = await discover_endpoints(target_url, wordlist_path)
        await broadcaster.send(EventType.FFUF_RESULT, {
            "count": len(fuzzed_endpoints),
            "endpoints": [{"url": ep.url, "method": ep.method, "purpose": ep.purpose} for ep in fuzzed_endpoints],
        })
    else:
        await broadcaster.send(EventType.LOG, {"message": "WORDLIST_PATH not set — skipping ffuf fuzzing"})

    # Phase 1.5: nuclei
    nuclei_templates = config("NUCLEI_TEMPLATES", default="")
    if nuclei_available():
        await broadcaster.send(EventType.NUCLEI_STARTED, {"templates": nuclei_templates or "default"})
        nuclei_endpoints = await run_nuclei(target_url, nuclei_templates)
        await broadcaster.send(EventType.NUCLEI_RESULT, {
            "count": len(nuclei_endpoints),
            "endpoints": [{"url": ep.url, "method": ep.method, "purpose": ep.purpose} for ep in nuclei_endpoints],
        })
    else:
        await broadcaster.send(EventType.LOG, {"message": "nuclei not available — skipping template scanning"})

    # Phase 2: browser crawling
    await broadcaster.send(EventType.BROWSER_EXPLORING, {"url": target_url})

    try:
        await client.call_tool_with_retry("browser_navigate", {"url": target_url})
    except RuntimeError as e:
        await broadcaster.send(EventType.ERROR, {"message": f"Navigation failed: {e}"})
        skipped_endpoints.append(EndpointInfo(url=target_url, method="NAV", purpose=f"Skipped: {e}"))
        state.update(_make_discovery_result(_deduplicate(fuzzed_endpoints + browser_endpoints), skipped_endpoints))
        return

    network_log = await client.call_tool_with_retry("browser_network_requests", {"static": False, "filter": ".*"})
    snapshot = await client.call_tool_with_retry("browser_snapshot", {})

    await _handle_login(client, llm, prompt_tool, snapshot, target_url, credentials, skipped_endpoints)

    playwright_tools = client.get_langchain_tools()
    all_tools = [*playwright_tools, prompt_tool]
    explorer = create_react_agent(llm, all_tools, prompt=EXPLORATION_SYSTEM_PROMPT)

    task = f"""Target URL: {target_url}

You are on this page NOW. Take a snapshot and start clicking elements to trigger API calls.

SNAPSHOT:
{snapshot}

NETWORK REQUESTS SO FAR:
{network_log}

Go ahead — start exploring!"""

    await broadcaster.send(EventType.LOG, {"message": "Starting browser exploration..."})
    try:
        await explorer.ainvoke(
            {"messages": [("human", task)]},
            {"recursion_limit": MAX_EXPLORATION_STEPS * 2},
        )
    except Exception as e:
        logger.info("Exploration ended: %s", e)

    final_network = await client.call_tool_with_retry("browser_network_requests", {"static": False, "filter": ".*"})
    all_requests = f"--- Initial ---\n{network_log}\n--- Final ---\n{final_network}"

    browser_endpoints, _, _ = await compile_endpoints(llm, all_requests, target_url)

    # Phase 3: merge
    endpoints = _deduplicate(fuzzed_endpoints + nuclei_endpoints + browser_endpoints)

    await broadcaster.send(EventType.BROWSER_RESULT, {
        "count": len(browser_endpoints),
        "endpoints": [{"url": ep.url, "method": ep.method, "purpose": ep.purpose} for ep in browser_endpoints],
    })
    await broadcaster.send(EventType.ENDPOINTS_DISCOVERED, {
        "total": len(endpoints),
        "ffuf": len(fuzzed_endpoints),
        "nuclei": len(nuclei_endpoints),
        "browser": len(browser_endpoints),
        "skipped": len(skipped_endpoints),
    })

    state.update(_make_discovery_result(endpoints, skipped_endpoints))
    await broadcaster.send(EventType.NODE_COMPLETE, {"node": "discovery", "status": state["status"]})


# ══════════════════════════════════════════════════════════════
# Sequencing phase — extracted from sequencing_node for event emission
# ══════════════════════════════════════════════════════════════

async def _run_sequencing(
    state: AgentState,
    llm: Any,
    prompt_tool: Any,
    broadcaster: EventBroadcaster,
    target_url: str,
) -> None:
    await broadcaster.send(EventType.NODE_STARTED, {"node": "sequencing"})

    endpoints = state.get("discovered_endpoints", [])
    if not endpoints:
        state.update({"workflow_sequence": [], "status": "done"})
        return

    sequences = _deduce_sequences(state, llm)
    if not sequences:
        await broadcaster.send(EventType.LOG, {"message": "LLM returned no sequences"})
        state.update({"workflow_sequence": [], "status": "done"})
        return

    await broadcaster.send(EventType.SEQUENCES_DEDUCED, {
        "count": len(sequences),
        "sequences": [
            {"name": s.name, "reasoning": s.reasoning, "steps": [{"method": st.method, "url": st.url, "purpose": st.purpose} for st in s.steps]}
            for s in sequences
        ],
    })

    display_text = _sequences_display(sequences)
    await broadcaster.send(EventType.LOG, {"message": display_text})

    choice_text = display_text + """Choose an option:
  1, 2, 3  —  Pick a sequence as-is
  e        —  Edit sequence #1 (modify steps)
  c        —  Enter a completely custom sequence

Your choice: """

    choice = (await prompt_tool.ainvoke({"prompt": choice_text})).strip().lower()

    if choice in ("1", "2", "3"):
        idx = int(choice) - 1
        if idx < len(sequences):
            workflow = [s.model_dump() for s in sequences[idx].steps]
        else:
            workflow = [s.model_dump() for s in sequences[0].steps]
    elif choice == "e" or choice == "c":
        workflow = await _get_user_choice(prompt_tool, sequences, target_url)
    else:
        workflow = [s.model_dump() for s in sequences[0].steps]

    state.update({"workflow_sequence": workflow, "status": "primary"})

    await broadcaster.send(EventType.SEQUENCE_SELECTED, {
        "steps": [{"method": s.get("method"), "url": s.get("url"), "purpose": s.get("purpose")} for s in workflow],
    })
    await broadcaster.send(EventType.NODE_COMPLETE, {"node": "sequencing", "status": state["status"]})


# ══════════════════════════════════════════════════════════════
# Primary testing phase — delegates to primary_testing_node
# ══════════════════════════════════════════════════════════════

async def _run_primary_testing(
    state: AgentState,
    llm: Any,
    prompt_tool: Any,
    broadcaster: EventBroadcaster,
    target_url: str,
    credentials: dict[str, str],
    browser_client: Any = None,
) -> None:
    await broadcaster.send(EventType.NODE_STARTED, {"node": "primary_testing"})

    result = await primary_testing_node(
        state,
        llm=llm,
        prompt_tool=prompt_tool,
        browser_client=browser_client,
        event_broadcaster=broadcaster,
    )
    state.update(result)

    for finding in state.get("primary_findings", []):
        await broadcaster.send(EventType.FINDING, {
            "type": finding.get("type"),
            "severity": finding.get("severity"),
            "description": finding.get("description"),
            "owasp_category": finding.get("owasp_category"),
        })

    await broadcaster.send(EventType.NODE_COMPLETE, {"node": "primary_testing", "status": state["status"]})


# ══════════════════════════════════════════════════════════════
# Verification + reporting phases — dual-stage verifier, then report
# ══════════════════════════════════════════════════════════════

async def _run_verification(
    state: AgentState,
    llm: Any,
    broadcaster: EventBroadcaster,
) -> None:
    await broadcaster.send(EventType.NODE_STARTED, {"node": "secondary_testing"})

    candidates = state.get("primary_findings", [])
    if not candidates:
        await broadcaster.send(EventType.LOG, {"message": "No candidate findings to verify"})
        state.update({"verified_findings": [], "status": "report"})
        await broadcaster.send(EventType.NODE_COMPLETE, {"node": "secondary_testing", "status": "report"})
        return

    result = await secondary_testing_node(
        state,
        llm=llm,
        event_broadcaster=broadcaster,
    )
    state.update(result)

    await broadcaster.send(EventType.NODE_COMPLETE, {"node": "secondary_testing", "status": state["status"]})


async def _run_reporting(
    state: AgentState,
    broadcaster: EventBroadcaster,
) -> None:
    await broadcaster.send(EventType.NODE_STARTED, {"node": "reporting"})

    result = await reporting_node(state, event_broadcaster=broadcaster)
    state.update(result)

    await broadcaster.send(EventType.NODE_COMPLETE, {"node": "reporting", "status": state["status"]})


# ---------------------------------------------------------------------------
# Dashboard static files (Vite build output). Mounted LAST so /api/* and
# /ws/* routes registered above always take precedence. When the frontend
# has not been built yet, "/" returns build instructions instead.
# ---------------------------------------------------------------------------

if DIST_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(DIST_DIR), html=True), name="dashboard")
else:
    from fastapi.responses import JSONResponse

    @app.get("/")
    async def dashboard_not_built():
        return JSONResponse(
            status_code=503,
            content={
                "detail": "Dashboard frontend not built.",
                "build": "cd src/api_sec_agent/ui/web && npm install && npm run build",
                "dev": "cd src/api_sec_agent/ui/web && npm run dev  (proxies /ws and /api to :9001)",
            },
        )
