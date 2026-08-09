from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles

from src.api_sec_agent.ui.events import EventBroadcaster, EventType, WebSocketBroadcaster
from src.api_sec_agent.ui.prompt_channel import create_ws_prompt_tool
from src.api_sec_agent.graph import create_graph
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.nodes.fuzzing import discover_endpoints, nuclei_available, run_nuclei
from src.api_sec_agent.nodes.discovery import (
    _deduplicate,
    _handle_login,
    _make_discovery_result,
    compile_endpoints,
    EXPLORATION_SYSTEM_PROMPT,
    MAX_EXPLORATION_STEPS,
    POST_LOGIN_WAIT,
)
from src.api_sec_agent.nodes.sequencing import (
    _deduce_sequences,
    _get_user_choice,
    _sequences_display,
)
from src.api_sec_agent.nodes.primary_testing import primary_testing_node
from src.api_sec_agent.nodes.secondary_testing import secondary_testing_node
from src.api_sec_agent.nodes.reporting import reporting_node
from src.api_sec_agent.playwright_mcp import PlaywrightMCPClient
from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.prompt_tool import create_prompt_user_tool
from src.api_sec_agent.models import EndpointInfo

from decouple import config
from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.prebuilt import create_react_agent

logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="API Security Agent", version="0.1.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def index():
    from fastapi.responses import FileResponse
    return FileResponse(str(STATIC_DIR / "index.html"))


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
    start_time = datetime.now(timezone.utc)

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

    elapsed = (datetime.now(timezone.utc) - start_time).total_seconds()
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
    elif choice == "e":
        workflow = await _get_user_choice(prompt_tool, sequences, target_url)
    elif choice == "c":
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
