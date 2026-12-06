"""Verifier tools — Option A core set bound to repo primitives.

- http_request        → httpx.AsyncClient + auth_headers (negative control via authenticated=False)
- tamper_object_id    → object-level authorization checks
- add_note/read_notes → VerifierState.notes backing store (InjectedState)
- submit_verdict      → intercepted by the tools node (never executed as a function)

Categories like BrowserActionFilter, web_search, terminal_execute and OOB
callbacks are intentionally NOT bound yet (no browser_client threading, no
OOB receiver in the repo). They can be added later without graph refactor.
"""

import json
import logging
from typing import Annotated, Any

import httpx
from langchain_core.tools import tool
from langgraph.prebuilt import InjectedState

from src.api_sec_agent.core.note_tool import get_note, save_note, search_notes
from src.api_sec_agent.verifier.state import VerifierState

logger = logging.getLogger(__name__)

_MAX_OBSERVED_BYTES = 20000  # upper bound for the observed_output accumulator

_AUTH_HEADER_KEYS = ("authorization", "cookie")


def _tamper_object_id(url: str, new_id: str | None = None) -> str:
    """Replace the final numeric id segment with another (default: 1 vs 2)."""
    import re

    m = re.search(r"(\D)(\d+)(/?)$", url.rstrip("/"))
    if not m:
        return url
    prefix, _, suffix = m.group(1), m.group(2), m.group(3)
    if new_id is not None:
        replacement = new_id
    else:
        replacement = "1" if m.group(2) != "1" else "2"
    return f"{prefix}{replacement}{suffix}"


def _strip_auth(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _AUTH_HEADER_KEYS}


def _clip(text: str, limit: int = 8000) -> str:
    if not text:
        return text
    if len(text) <= limit * 2:
        return text
    return (
        text[:limit]
        + f"\n...[TRUNCATED {len(text) - limit * 2} BYTES]...\n"
        + text[-limit:]
    )


def _extract_token_hint(text: str) -> str:
    """Emit a hint when a JSON response carries an auth token the model can store."""
    if not text:
        return ""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return ""
    if not isinstance(data, dict):
        return ""
    for key in ("auth_token", "access_token", "token"):
        if isinstance(data.get(key), str) and data[key]:
            return (
                f"\n[TOKEN] Found {key} in this response. Call "
                "capture_auth_token(name='<label>', token=<value>) to use it "
                "for subsequent authenticated=True requests."
            )
    return ""


def make_http_request_tool(client: httpx.AsyncClient):
    """Bind an httpx client to the http_request tool (client injected up-front)."""

    @tool
    async def http_request(
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        authenticated: bool = True,
        token_name: str = "default",
        state: Annotated[VerifierState, InjectedState] = None,  # type: ignore[assignment]
    ) -> str:
        """Send an HTTP request.

        If authenticated=True, attach an Authorization: Bearer <token> from the
        stored session tokens (captured via capture_auth_token), defaulting to
        the token named 'default'. If authenticated=False, send WITHOUT any
        auth — the canonical negative control for authorization findings.

        Explicit 'authorization'/'cookie' headers always take precedence over
        stored tokens."""
        base = dict(state.get("auth_headers") or {}) if authenticated else {}
        auth_attached = False
        if authenticated and not any(k.lower() in _AUTH_HEADER_KEYS for k in base):
            token = (state.get("session_tokens") or {}).get(token_name)
            if token:
                base["Authorization"] = f"Bearer {token}"
                auth_attached = True
        base.update(headers or {})
        base.setdefault("User-Agent", "api-sec-agent/0.1.0")
        body_bytes = body.encode() if body else None
        try:
            if method.lower() == "get":
                r = await client.get(url, headers=base, timeout=15)
            elif method.lower() == "post":
                r = await client.post(url, headers=base, content=body_bytes, timeout=15)
            elif method.lower() == "put":
                r = await client.put(url, headers=base, content=body_bytes, timeout=15)
            elif method.lower() == "delete":
                r = await client.delete(url, headers=base, timeout=15)
            else:
                r = await client.request(method.upper(), url, headers=base, content=body_bytes, timeout=15)
            hint = _extract_token_hint(r.text)
            return (
                f"status={r.status_code}\n"
                f"auth=attached:{auth_attached}\n"
                f"authenticated_flag={authenticated}\n"
                f"headers={dict(r.headers)}\n"
                f"body={_clip(r.text)}{hint}"
            )
        except httpx.RequestError as e:
            return f"REQUEST_FAILED: {e}"

    return http_request


@tool
def tamper_object_id(
    url: str,
    new_id: str | None = None,
) -> str:
    """Return a variant of url with the trailing numeric object id replaced
    (default swaps to a different id, e.g. 1 -> 2). Use with http_request to test
    object-level authorization."""
    return _tamper_object_id(url, new_id)

@tool
async def capture_auth_token(
    name: str,
    token: str,
    state: Annotated[VerifierState, InjectedState] = None,  # type: ignore[assignment]
) -> str:
    """Store an auth token (e.g. a JWT returned by a login endpoint) under a
    label so later http_request(authenticated=True, token_name=... ) calls can
    attach it automatically as `Authorization: Bearer <token>`. Call this right
    after a login/register response that includes an auth token. Do NOT paste
    long tokens into headers manually."""
    tokens = state.setdefault("session_tokens", {})
    tokens[name] = token
    return f"session token stored under '{name}'"

@tool
async def submit_verdict(
    verdict: str,
    rationale: str,
    evidence: str = "",
) -> str:
    """Finalize the verification. Call ONLY when you have an actual verdict:
    'confirmed' only after reproducing the vulnerability; 'rejected' only after
    POSITIVE disproof; otherwise 'inconclusive'. Never reject for lack of
    reproduction."""
    raise RuntimeError(
        "submit_verdict must be intercepted by the tools node, never executed as a function"
    )

# Note tool
# Integrates with note_tool.py to provide persistent note storage across verifier sessions.
@tool
def add_note(key: str, value: str) -> str:
    """Save a persistent note across verifier sessions."""
    if not key.strip():
        return "note rejected: key cannot be empty"

    save_note(key, value)
    return f"persistent note saved: {key}"

@tool
def read_note(key: str) -> str:
    """Read a persistent note by key."""
    value = get_note(key)
    return value if value is not None else f"no note found: {key}"

@tool
def query_notes(query: str, limit: int = 20) -> str:
    """Search persistent notes by key or value."""
    results = search_notes(query, limit)
    if not results:
        return f"no notes found matching: {query}"
    return "\n".join(f"{r['key']}: {r['value']} (updated {r['updated_at']})" for r in results)

def default_tool_set(client: httpx.AsyncClient) -> list[Any]:
    return [
        make_http_request_tool(client),
        tamper_object_id,
        capture_auth_token,
        add_note,
        read_note,
        query_notes,
        submit_verdict,
    ]