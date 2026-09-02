import asyncio
import json
import logging
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
import yaml
from decouple import config
from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.prebuilt import create_react_agent

from src.api_sec_agent.state import AgentState
from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.llm_output import parse_endpoint_registry
from src.api_sec_agent.models import EndpointInfo, EndpointRegistry
from src.api_sec_agent.nodes.fuzzing import discover_endpoints, nuclei_available, run_nuclei
from src.api_sec_agent.playwright_mcp import PlaywrightMCPClient
from src.api_sec_agent.prompt_tool import create_prompt_user_tool
from src.api_sec_agent.telemetry import log_discovery_result, log_llm_interaction

logger = logging.getLogger(__name__)

MAX_EXPLORATION_STEPS = 8
POST_LOGIN_WAIT = 3.0

_INTERACTIVE_RE = re.compile(
    r"\b(?:button|link|textbox|combobox|checkbox|radio|menuitem|listbox|searchbox|tab|option)\b"
    r"|role\s*=\s*[\"']?(?:button|link|textbox|combobox|menu|tab)\b",
    re.IGNORECASE,
)


def _has_interactive_elements(snapshot: str) -> bool:
    """Return True if the accessibility snapshot exposes any clickable/typeable UI.

    Plain-text/JSON pages (e.g. a bare API server) expose no such roles, so we
    can cheaply skip browser exploration without burning LLM turns.
    """
    if not snapshot:
        return False
    return bool(_INTERACTIVE_RE.search(snapshot))


_SPEC_PROBE_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
]

_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "", "", ""))


def _resolve_openapi_base(spec: dict, target_url: str) -> str:
    """Resolve the base URL a spec's paths are relative to.

    Prefers OpenAPI 3 `servers[0].url`, falls back to Swagger 2 `basePath`,
    then the target URL itself. Absolute server URLs are used as-is.
    """
    prefix = ""
    servers = spec.get("servers") or []
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        prefix = servers[0].get("url") or ""
    if not prefix and isinstance(spec.get("basePath"), str):
        prefix = spec["basePath"]

    if not prefix:
        return target_url.rstrip("/")
    if prefix.startswith(("http://", "https://")):
        return prefix.rstrip("/")
    origin = _origin(target_url)
    stripped = prefix.strip("/")
    return f"{origin}/{stripped}" if stripped else origin


def _parse_openapi_endpoints(spec: dict, base_url: str) -> list[EndpointInfo]:
    """Convert an OpenAPI/Swagger spec (JSON/YAML dict) into EndpointInfo items."""
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []

    base = _resolve_openapi_base(spec, base_url)
    endpoints: list[EndpointInfo] = []

    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            full_url = f"{base}/{path.lstrip('/')}"
            tags = op.get("tags") or []
            tag_prefix = f"[{', '.join(tags)}] " if isinstance(tags, list) and tags else ""
            purpose = (op.get("summary") or op.get("description") or op.get("operationId") or "").strip()
            endpoints.append(EndpointInfo(
                url=full_url,
                method=method.upper(),
                purpose=f"{tag_prefix}{purpose}".strip() or f"OpenAPI {method.upper()} {path}",
            ))

    return endpoints


def _parse_spec_text(text: str) -> dict:
    """Parse a spec payload as JSON, falling back to YAML."""
    if not text or not text.strip():
        return {}
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, ValueError):
        pass
    try:
        data = yaml.safe_load(text)
        return data if isinstance(data, dict) else {}
    except yaml.YAMLError:
        return {}


async def _fetch_spec_from_source(source: str) -> dict:
    """Fetch/read a spec from a URL or local file path and parse it."""
    if source.startswith(("http://", "https://")):
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as c:
            resp = await c.get(source)
            resp.raise_for_status()
            return _parse_spec_text(resp.text)
    with open(source, encoding="utf-8") as f:
        return _parse_spec_text(f.read())


async def _ingest_openapi_endpoints(target_url: str) -> list[EndpointInfo]:
    """Load endpoints directly from an OpenAPI spec.

    Uses the OPENAPI_SPEC config (URL or local file path) when set; otherwise
    auto-probes standard spec locations on the target.
    """
    source = config("OPENAPI_SPEC", default="").strip()

    if source:
        logger.info("Loading OpenAPI spec from OPENAPI_SPEC=%s", source)
        try:
            spec = await _fetch_spec_from_source(source)
        except (OSError, httpx.HTTPError, ValueError) as e:
            logger.warning("Failed to load OpenAPI spec from %s: %s", source, e)
            spec = {}
    else:
        spec = {}
        for probe in _SPEC_PROBE_PATHS:
            url = target_url.rstrip("/") + probe
            try:
                spec = await _fetch_spec_from_source(url)
            except (httpx.HTTPError, OSError, ValueError) as e:
                logger.debug("OpenAPI probe %s failed: %s", url, e)
                continue
            if spec:
                logger.info("Found OpenAPI spec at %s", url)
                break

    return _parse_openapi_endpoints(spec, target_url)


EXPLORATION_SYSTEM_PROMPT = """You are an API discovery **explorer** on a web page. Your ONLY goal is to click around and trigger network requests.

RULES:
1. You are already on the page — DO NOT call browser_navigate.
2. Take a snapshot to see the page. Hunt for interactive elements: links, buttons, tabs, menus, list items, cards, accordions, forms, search boxes.
3. After every click, call browser_network_requests(static=False) to collect what was triggered.
4. If you see a form with login fields, use prompt_user to get credentials then type and submit.
5. Click through different elements — forms, dropdowns, cards, nav links — to trigger different API calls. If clicking one element only reloads the same page, move on to another.
6. If the snapshot contains NO links, buttons, or other clickable elements, output the single word: NO_UI
7. When you have explored enough, output the single word: FINISHED"""


AUTH_AGENT_SYSTEM_PROMPT = """You are an **authentication agent** operating a browser. Your ONLY goal is to log in to the target application (registering a new account first if one does not exist).

CREDENTIALS:
- The username/email and password are provided in your task. Use exactly those.
- Do NOT ask the user for credentials unless the task explicitly says they are missing.

WORKFLOW:
1. If not already on the login page, call browser_navigate to reach it.
2. Take a browser_snapshot to see the page.
3. Find the login form (or a registration form if the account may not exist yet). Use browser_click to open it if a button/link is required.
4. Fill the username/email and password fields with browser_type, then submit (browser_click the submit button, or browser_type with submit=true).
5. If login fails because the account does not exist, first complete any registration flow using the same credentials, then log in.
6. Verify authentication succeeded: check browser_network_requests for the auth request returning 2xx (e.g. POST /api/login -> 200), or confirm the page navigated to an authenticated area (dashboard/profile).
7. When authenticated, output EXACTLY the single word: AUTH_OK

RULES:
- Never ask the user for secrets via prompt_user unless credentials were not supplied.
- Never output the raw credentials or full tokens.
- If you cannot authenticate after reasonable attempts, output: AUTH_FAILED"""

COMPILE_PROMPT = """You are an API discovery compiler.

Below are all network requests captured during page exploration. Extract API endpoints from them.

NETWORK REQUESTS:
{all_requests}

Populate the "endpoints" array with discovered API endpoints.
If a request has an API-like URL pattern (contains /api/, /v1/, /graphql, or similar), include it.
Exclude static resources (images, CSS, fonts, js bundles).
Exclude ANY request that returned an HTTP error status (404, 4xx, 5xx), was marked
NOT FOUND, or failed (DNS/timeout/ERR_*). Only requests that succeeded (2xx/3xx) are
real endpoints.

Return ONLY valid JSON matching this EXACT schema — no markdown, no code fences, no extra text:
{{
  "endpoints": [
    {{"url": "http://localhost:8888/full/url/path", "method": "GET", "purpose": "what this endpoint does"}}
  ]
}}
The "url" field MUST be the FULL absolute URL (e.g. http://localhost:8888/identity/api/v2/user/dashboard), never a relative path."""

COMPILE_SYSTEM_PROMPT = "You are an API discovery compiler. Output ONLY valid JSON matching the EndpointRegistry schema. No markdown, no code fences, no extra text."


async def discovery_node(
    state: AgentState,
    client: PlaywrightMCPClient | None = None,
    llm: Any | None = None,
    prompt_tool: Any | None = None,
    discovery_log_path: str | None = None,
    event_broadcaster: Any | None = None,
) -> dict:
    target_url = state["target_url"]

    external_client = client is not None
    if client is None:
        client = PlaywrightMCPClient()
        await client.start()

    skipped_endpoints: list[EndpointInfo] = []
    fuzzed_endpoints: list[EndpointInfo] = []
    nuclei_endpoints: list[EndpointInfo] = []
    openapi_endpoints: list[EndpointInfo] = []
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

        # We will be adding more phase as we grow the deterministic discovery with integration with the LLM
        # ════════════════════════════════════════════
        # PHASE 1.5 — nuclei template scanning (optional)
        # ════════════════════════════════════════════
        nuclei_templates = config("NUCLEI_TEMPLATES", default="")
        if nuclei_available():
            nuclei_endpoints = await run_nuclei(target_url, nuclei_templates)
            logger.info("nuclei discovered %d endpoint(s)", len(nuclei_endpoints))
        else:
            logger.info("nuclei not available — skipping template scanning")

        # ════════════════════════════════════════════
        # PHASE 1.75 — OpenAPI spec ingestion
        # ════════════════════════════════════════════
        openapi_endpoints = await _ingest_openapi_endpoints(target_url)
        logger.info("openapi discovered %d endpoint(s)", len(openapi_endpoints))

        # ════════════════════════════════════════════
        # PHASE 2 — Browser-based crawling
        # ════════════════════════════════════════════
        llm = llm or load_llm("discovery")
        prompt_tool = prompt_tool or create_prompt_user_tool()

        try:
            await client.call_tool_with_retry("browser_navigate", {"url": target_url})
        except RuntimeError as e:
            logger.error("Navigation failed: %s", e)
            skipped_endpoints.append(EndpointInfo(
                url=target_url, method="NAV",
                purpose=f"Skipped: navigation failed - {e}",
            ))
            endpoints = _deduplicate(fuzzed_endpoints + openapi_endpoints + browser_endpoints)
            return _make_discovery_result(
                endpoints, skipped_endpoints, discovery_log_path,
            )

        network_log = await client.call_tool_with_retry(
            "browser_network_requests", {"static": False, "filter": ".*"},
        )
        snapshot = await client.call_tool_with_retry("browser_snapshot", {})

        has_ui = _has_interactive_elements(snapshot)
        if not has_ui:
            logger.info(
                "No interactive elements in snapshot — skipping browser login/exploration for %s",
                target_url,
            )

        if has_ui:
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

        if has_ui:
            logger.info("Starting ReAct exploration for %s", target_url)
            try:
                await explorer.ainvoke(
                    {"messages": [("human", task)]},
                    {"recursion_limit": MAX_EXPLORATION_STEPS * 2},
                )
            except Exception as e:
                logger.info("Exploration ended: %s", e)
        else:
            logger.info(
                "Skipping ReAct exploration — no interactive UI on %s", target_url
            )

        final_network = await client.call_tool_with_retry(
            "browser_network_requests", {"static": False, "filter": ".*"},
        )

        all_requests = f"--- Initial ---\n{network_log}\n--- Final ---\n{final_network}"

        browser_endpoints, _, _ = await compile_endpoints(llm, all_requests, target_url)

        # ════════════════════════════════════════════
        # PHASE 3 — Merge + Deduplicate
        # ════════════════════════════════════════════
        endpoints = _deduplicate(fuzzed_endpoints + nuclei_endpoints + openapi_endpoints + browser_endpoints)

        logger.info("Discovered %d endpoint(s) total: %d ffuf + %d nuclei + %d openapi + %d browser + %d skipped",
                     len(endpoints), len(fuzzed_endpoints), len(nuclei_endpoints), len(openapi_endpoints), len(browser_endpoints), len(skipped_endpoints))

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


async def run_browser_auth(
    client: PlaywrightMCPClient,
    llm: Any,
    prompt_tool: Any,
    credentials: dict[str, str],
    target_url: str,
    max_steps: int = 8,
) -> dict[str, str]:
    """Log in (or register + log in) through the browser via a ReAct authentication agent.

    Delegates the whole login/registration flow to the React browser agent, then
    extracts the resulting session cookie/token from the browser.

    Returns a header dict ({"Cookie": ...} or {"Authorization": ...}) reused for
    raw-HTTP requests, or {} if authentication could not be completed.
    """
    username = credentials.get("username") or credentials.get("email") or ""
    password = credentials.get("password") or ""

    if not username:
        username = await prompt_tool.ainvoke({"prompt": f"Enter username or email for {target_url}:"})
    if not password:
        password = await prompt_tool.ainvoke({"prompt": "Enter password:"})

    playwright_tools = client.get_langchain_tools()
    all_tools = [*playwright_tools, prompt_tool]
    auth_agent = create_react_agent(llm, all_tools, prompt=AUTH_AGENT_SYSTEM_PROMPT)

    task = f"""Target: {target_url}

Authenticate with the following credentials:
  username/email: {username}
  password: {password}

Register the account first if it does not exist, then log in. Verify authentication succeeded, then output AUTH_OK."""

    logger.info("Starting React browser authentication for %s", target_url)

    try:
        await auth_agent.ainvoke(
            {"messages": [("human", task)]},
            {"recursion_limit": max_steps * 2},
        )
    except Exception as e:
        logger.warning("Authentication agent ended: %s", e)

    return await _extract_browser_session(client, target_url)


async def _extract_browser_session(browser_client: PlaywrightMCPClient, target_url: str) -> dict[str, str]:
    """Read cookies/token from the browser session and map them to HTTP headers."""
    if browser_client.has_tool("browser_cookie_list"):
        cookies_text = ""
        try:
            cookies_text = await browser_client.call_tool_with_retry("browser_cookie_list", {"url": target_url})
        except RuntimeError as e:
            logger.debug("browser_cookie_list failed: %s", e)

        if cookies_text:
            for line in cookies_text.splitlines():
                low = line.lower()
                if "auth" in low or "session" in low or "token" in low or "jwt" in low:
                    if "=" in line:
                        name, _, rest = line.partition("=")
                        value = rest.split()[0].strip().rstrip(";").strip('"')
                        name = name.strip().strip('"')
                        if name and value:
                            logger.info("Browser session cookie extracted: %s", name)
                            return {"Cookie": f"{name}={value}"}

    if browser_client.has_tool("browser_evaluate"):
        try:
            eval_out = await browser_client.call_tool_with_retry(
                "browser_evaluate", {"function": "() => document.cookie"},
            )
            cookies = _parse_cookie_string(eval_out)
            if cookies:
                logger.info("Browser session cookies found: %s", sorted(cookies.keys()))
            for pref in ("auth", "session", "token", "jwt", "__session"):
                if pref in cookies:
                    logger.info("Browser session cookie extracted: %s", pref)
                    return {"Cookie": f"{pref}={cookies[pref]}"}
            for name, value in cookies.items():
                if any(k in name.lower() for k in ("id", "sid", "user")):
                    return {"Cookie": f"{name}={value}"}
            if cookies:
                first = next(iter(cookies.items()))
                logger.info("Browser cookie extracted (no auth marker found): %s", first[0])
                return {"Cookie": f"{first[0]}={first[1]}"}
        except RuntimeError as e:
            logger.debug("browser_evaluate document.cookie failed: %s", e)

    return {}


def _parse_cookie_string(text: str) -> dict[str, str]:
    """Parse cookie text (possibly wrapped in MCP result markup) into a name->value map."""
    if not text:
        return {}
    body = text
    if "document.cookie" in body:
        for line in body.splitlines():
            s = line.strip().lstrip('"')
            if "=" in s and (";" in s or s.count("=") >= 1):
                body = s
                break
    body = body.split("```")[0].strip().strip('"')
    result: dict[str, str] = {}
    for part in body.split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            k = k.strip().strip('"')
            v = v.strip().strip('"')
            if k:
                result[k] = v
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
    """Delegate login/registration entirely to the React browser agent.

    Kept as a thin wrapper so callers (server UI, discovery node) keep a stable
    signature while the actual auth is performed by the ReAct agent.
    """
    headers = await run_browser_auth(client, llm, prompt_tool, credentials, target_url)
    if not headers:
        logger.warning("Browser authentication produced no session")
        skipped_endpoints.append(EndpointInfo(
            url=target_url, method="LOGIN",
            purpose="Skipped: browser auth produced no session",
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


def _failed_request_urls(all_requests: str) -> set[str]:
    """Collect (method, url) pairs from the captured network log that FAILED.

    The Playwright network log lines look like:
        "2. [GET] http://localhost:5000/v1/users => [404] NOT FOUND"
        "26. [GET] http://openapi.json/ => [FAILED] net::ERR_NAME_NOT_RESOLVED"

    The browser explorer probes many speculative paths that do not exist, so any
    URL recorded with a 4xx/5xx status or a failure marker is NOT a real endpoint.
    """
    failed: set[str] = set()
    if not all_requests:
        return failed
    for line in all_requests.splitlines():
        m = re.search(r"\[\s*(\w+)\s*\]\s*(https?://\S+)\s*=>\s*\[(\d{3}|FAILED|ERROR)", line)
        if not m:
            continue
        method = m.group(1).upper()
        url = m.group(2).rstrip("],").rstrip()
        status = m.group(3)
        if status == "FAILED" or status == "ERROR" or int(status) >= 400:
            failed.add((method, url))
    return failed


async def compile_endpoints(
    llm: Any,
    all_requests: str,
    base_url: str,
) -> tuple[list[EndpointInfo], str, bool]:
    """Extract browser-discovered endpoints from captured network requests.

    Returns (endpoints, raw_response, parsed_ok). On validation failure it
    retries once with a corrective prompt before giving up. Endpoints that the
    LLM reports for URLs that returned an HTTP error in the captured log are
    filtered out deterministically.
    """
    failed = _failed_request_urls(all_requests)
    compile_human = COMPILE_PROMPT.format(all_requests=all_requests)

    async def _attempt(human_prompt: str) -> tuple[list[EndpointInfo], str, bool]:
        response = await llm.ainvoke([
            SystemMessage(content=COMPILE_SYSTEM_PROMPT),
            HumanMessage(content=human_prompt),
        ])
        raw_content = response.content
        result = parse_endpoint_registry(raw_content)
        if not result.ok:
            logger.info("compile attempt failed: %s", "; ".join(result.warnings))
            return [], raw_content, False

        endpoints = result.value.endpoints
        kept: list[EndpointInfo] = []
        for ep in endpoints:
            if not ep.purpose:
                ep.purpose = f"Browser: {ep.method} {ep.url}"
            if (ep.method.upper(), ep.url.rstrip("/")) in failed:
                logger.warning(
                    "Dropping hallucinated endpoint %s %s (captured as failed request)",
                    ep.method, ep.url,
                )
                continue
            kept.append(ep)
        return kept, raw_content, True

    endpoints, raw_response, ok = await _attempt(compile_human)
    if ok:
        log_llm_interaction(
            source="discovery.compile", system_prompt=COMPILE_SYSTEM_PROMPT,
            human_prompt=compile_human, raw_response=raw_response, parsed_ok=True,
        )
        return endpoints, raw_response, True

    corrective = (
        "Your previous response failed to parse. Return ONLY valid JSON in this EXACT shape:\n"
        '{"endpoints": [{"url": "http://HOST:PORT/full/url/path", "method": "GET", '
        '"purpose": "what it does"}]}\n'
        'Use the "url" key with the FULL absolute URL — never "path" or a relative URL.\n\n'
        "NETWORK REQUESTS:\n" + all_requests
    )

    endpoints, raw_response2, ok2 = await _attempt(corrective)
    log_llm_interaction(
        source="discovery.compile", system_prompt=COMPILE_SYSTEM_PROMPT,
        human_prompt=corrective, raw_response=raw_response2 or raw_response,
        parsed_ok=ok2,
        error=None if ok2 else "compile retry failed",
    )
    return endpoints, raw_response2 or raw_response, ok2
