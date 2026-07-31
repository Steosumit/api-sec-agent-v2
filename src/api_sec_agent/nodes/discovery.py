import asyncio
import logging
from typing import Any

from decouple import config
from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.prebuilt import create_react_agent

from src.api_sec_agent.state import AgentState
from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.models import EndpointInfo, EndpointRegistry
from src.api_sec_agent.nodes.fuzzing import discover_endpoints
from src.api_sec_agent.playwright_mcp import PlaywrightMCPClient
from src.api_sec_agent.prompt_tool import create_prompt_user_tool
from src.api_sec_agent.telemetry import log_discovery_result, log_llm_interaction

logger = logging.getLogger(__name__)

MAX_EXPLORATION_STEPS = 8
POST_LOGIN_WAIT = 3.0

EXPLORATION_SYSTEM_PROMPT = """You are an API discovery **explorer** on a web page. Your ONLY goal is to click around and trigger network requests.

RULES:
1. You are already on the page — DO NOT call browser_navigate.
2. Take a snapshot to see the page. Click buttons, links, list items, cards, tabs.
3. After every click, call browser_network_requests(static=False) to collect what was triggered.
4. If you see a form with login fields, use prompt_user to get credentials then type and submit.
5. Keep exploring — click 3-5 different elements to trigger different API calls.
6. When you have explored enough, output the single word: FINISHED"""


LOGIN_GATE_PROMPT = """Look at this page snapshot.

PAGE SNAPSHOT:
{snapshot}

Does this page have a login button, "Log in" link, or "Sign in" button?
If yes, return the exact ref of that element.
If no, return: NONE"""

LOGIN_FORM_PROMPT = """Look at this page snapshot. This should now show a login or registration form.

PAGE SNAPSHOT:
{snapshot}

If you can see a login form with email and password fields, return:
EMAIL_REF|PASSWORD_REF|SUBMIT_REF

If you cannot see a login form, return: NONE"""

COMPILE_PROMPT = """You are an API discovery compiler.

Below are all network requests captured during page exploration. Extract API endpoints from them.

NETWORK REQUESTS:
{all_requests}

Populate the "endpoints" array with discovered API endpoints.
If a request has an API-like URL pattern (contains /api/, /v1/, /graphql, or similar), include it.
Exclude static resources (images, CSS, fonts, js bundles)."""


async def discovery_node(
    state: AgentState,
    client: PlaywrightMCPClient | None = None,
    llm: Any | None = None,
    prompt_tool: Any | None = None,
    discovery_log_path: str | None = None,
) -> dict:
    target_url = state["target_url"]

    external_client = client is not None
    if client is None:
        client = PlaywrightMCPClient()
        await client.start()

    skipped_endpoints: list[EndpointInfo] = []
    fuzzed_endpoints: list[EndpointInfo] = []
    browser_endpoints: list[EndpointInfo] = []

    try:
        # ════════════════════════════════════════════
        # PHASE 1 — ffuf directory brute-forcing
        # ════════════════════════════════════════════
        wordlist_path = config("WORDLIST_PATH", default="")
        if wordlist_path:
            fuzzed_endpoints = await discover_endpoints(target_url, wordlist_path)
            logger.info("ffuf discovered %d endpoint(s)", len(fuzzed_endpoints))
        else:
            logger.info("WORDLIST_PATH not set — skipping ffuf fuzzing")

        # ════════════════════════════════════════════
        # PHASE 2 — Browser-based crawling
        # ════════════════════════════════════════════
        llm = llm or load_llm()
        prompt_tool = prompt_tool or create_prompt_user_tool()

        try:
            await client.call_tool_with_retry("browser_navigate", {"url": target_url})
        except RuntimeError as e:
            logger.error("Navigation failed: %s", e)
            skipped_endpoints.append(EndpointInfo(
                url=target_url, method="NAV",
                purpose=f"Skipped: navigation failed - {e}",
            ))
            endpoints = _deduplicate(fuzzed_endpoints + browser_endpoints)
            return _make_discovery_result(
                endpoints, skipped_endpoints, discovery_log_path,
            )

        network_log = await client.call_tool_with_retry(
            "browser_network_requests", {"static": False, "filter": ".*"},
        )
        snapshot = await client.call_tool_with_retry("browser_snapshot", {})

        await _handle_login(
            client, llm, prompt_tool, snapshot, target_url,
            state.get("credentials", {}), skipped_endpoints,
        )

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

        logger.info("Starting ReAct exploration for %s", target_url)
        try:
            await explorer.ainvoke(
                {"messages": [("human", task)]},
                {"recursion_limit": MAX_EXPLORATION_STEPS * 2},
            )
        except Exception as e:
            logger.info("Exploration ended: %s", e)

        final_network = await client.call_tool_with_retry(
            "browser_network_requests", {"static": False, "filter": ".*"},
        )

        all_requests = f"--- Initial ---\n{network_log}\n--- Final ---\n{final_network}"

        compile_human = COMPILE_PROMPT.format(all_requests=all_requests)

        try:
            response = await llm.ainvoke([
                SystemMessage(content="You are an API discovery compiler. Output ONLY valid JSON matching the EndpointRegistry schema. No markdown, no code fences, no extra text."),
                HumanMessage(content=compile_human),
            ])
            raw = response.content.strip()
            if raw.startswith("```"):
                raw = raw.removeprefix("```").removeprefix("json").strip()
                raw = raw.removesuffix("```").strip()
            start = raw.find("{")
            end = raw.rfind("}")
            if start != -1 and end != -1 and end > start:
                raw = raw[start:end+1]
            compiled = EndpointRegistry.model_validate_json(raw)
            browser_endpoints = compiled.endpoints
            for ep in browser_endpoints:
                if not ep.purpose:
                    ep.purpose = f"Browser: {ep.method} {ep.url}"
            log_llm_interaction(
                source="discovery.compile", system_prompt="You are an API discovery compiler.",
                human_prompt=compile_human, raw_response=response.content, parsed_ok=True,
            )
        except Exception as e:
            browser_endpoints = []
            log_llm_interaction(
                source="discovery.compile", system_prompt="You are an API discovery compiler.",
                human_prompt=compile_human, raw_response="", parsed_ok=False, error=str(e),
            )

        # ════════════════════════════════════════════
        # PHASE 3 — Merge + Deduplicate
        # ════════════════════════════════════════════
        endpoints = _deduplicate(fuzzed_endpoints + browser_endpoints)

        logger.info("Discovered %d endpoint(s) total: %d ffuf + %d browser + %d skipped",
                     len(endpoints), len(fuzzed_endpoints), len(browser_endpoints), len(skipped_endpoints))

    finally:
        if not external_client:
            await client.stop()

    return _make_discovery_result(
        endpoints, skipped_endpoints, discovery_log_path,
    )


def _make_discovery_result(
    endpoints: list[EndpointInfo],
    skipped_endpoints: list[EndpointInfo],
    log_path: str | None = None,
) -> dict:
    result = {
        "discovered_endpoints": endpoints,
        "skipped_endpoints": skipped_endpoints,
        "status": "sequencing" if endpoints else "done",
    }
    log_discovery_result(result, path=log_path)
    return result


async def _handle_login(
    client: PlaywrightMCPClient,
    llm: any,
    prompt_tool: any,
    snapshot: str,
    target_url: str,
    credentials: dict[str, str],
    skipped_endpoints: list[EndpointInfo],
) -> None:
    login_detect = await llm.ainvoke([
        SystemMessage(content="You are a web analyst. Be concise."),
        HumanMessage(content=LOGIN_GATE_PROMPT.format(snapshot=snapshot)),
    ])
    gate_ref = login_detect.content.strip()
    logger.info("Login gate check: %s", gate_ref[:60])

    if gate_ref.upper() == "NONE":
        return

    try:
        await client.call_tool_with_retry("browser_click", {"target": gate_ref})
        await asyncio.sleep(1.5)
    except RuntimeError as e:
        logger.warning("Login gate click failed: %s", e)
        return

    new_snapshot = await client.call_tool_with_retry("browser_snapshot", {})
    form_detect = await llm.ainvoke([
        SystemMessage(content="You are a web analyst. Be concise."),
        HumanMessage(content=LOGIN_FORM_PROMPT.format(snapshot=new_snapshot)),
    ])
    form_text = form_detect.content.strip()
    logger.info("Login form detection: %s", form_text[:80])

    if form_text.upper() == "NONE":
        logger.info("No login form found after clicking gate")
        return

    parts = form_text.split("|")
    if len(parts) < 3:
        logger.warning("Could not parse login form refs from: %s", form_text)
        return

    email_ref, password_ref, submit_ref = parts[0].strip(), parts[1].strip(), parts[2].strip()

    email = credentials.get("email") or await prompt_tool.ainvoke({"prompt": f"Enter email for {target_url}:"})
    password = credentials.get("password") or await prompt_tool.ainvoke({"prompt": "Enter password:"})

    try:
        await client.call_tool_with_retry("browser_type", {"target": email_ref, "text": email})
        await client.call_tool_with_retry("browser_type", {"target": password_ref, "text": password, "submit": True})
        await asyncio.sleep(1)
        await client.call_tool_with_retry("browser_click", {"target": submit_ref})
        await asyncio.sleep(POST_LOGIN_WAIT)
        logger.info("Login completed")
    except RuntimeError as e:
        logger.warning("Login flow failed: %s", e)
        skipped_endpoints.append(EndpointInfo(
            url=target_url, method="LOGIN",
            purpose=f"Skipped: login failed - {e}",
        ))


def _deduplicate(endpoints: list[EndpointInfo]) -> list[EndpointInfo]:
    seen: set[str] = set()
    result: list[EndpointInfo] = []
    for ep in endpoints:
        key = f"{ep.method}:{ep.url.strip().lower().rstrip('/')}"
        if key not in seen:
            seen.add(key)
            result.append(ep)
    return result
