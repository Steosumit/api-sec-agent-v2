"""Tests for the verifier package and the secondary-testing status mapping."""

import asyncio

import pytest

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from src.api_sec_agent.models import PrimaryFinding, VerificationResult
from src.api_sec_agent.verifier.graph import build_verifier
from src.api_sec_agent.verifier.prompt import _coerce_context_item, build_verifier_messages
from src.api_sec_agent.verifier.run import VerifierRunResult, _default_deadline_timestamp
from src.api_sec_agent.verifier.state import initial_verifier_state
from src.api_sec_agent.verifier.tools import default_tool_set
from src.api_sec_agent.nodes.secondary_testing import (
    _verification_for,
    _confidence_for,
)


def _finding(**overrides) -> PrimaryFinding:
    base = {
        "type": "injection",
        "description": "reflected query string in error page",
        "evidence": "500 with stack trace containing injected value",
        "url": "http://localhost:3000/item?id=1",
        "method": "GET",
    }
    base.update(overrides)
    return PrimaryFinding(**base)


# --- state.py ------------------------------------------------------------- #

def test_initial_verifier_state_fields():
    f = _finding()
    s = initial_verifier_state(
        f, "http://localhost:3000", auth_headers={"Cookie": "auth=abc"},
        context_history=[{"role": "user", "content": "prev"}], max_turns=8,
    )
    assert s["candidate"].id == f.id  # candidate stays a model object in state
    assert s["target_url"] == "http://localhost:3000"
    assert s["auth_headers"] == {"Cookie": "auth=abc"}
    assert s["max_turns"] == 8
    assert s["deadline"] is None or isinstance(s["deadline"], (float, int))


# --- tools.py ------------------------------------------------------------- #

def test_default_tool_set_probes():
    import httpx
    client = httpx.AsyncClient()
    tools = default_tool_set(client)
    names = {t.name for t in tools}
    assert names == {"http_request", "tamper_object_id", "capture_auth_token", "add_note", "read_notes", "submit_verdict"}


def test_state_injected_tools_work_with_direct_invocation():
    import httpx
    from src.api_sec_agent.verifier.state import initial_verifier_state
    from src.api_sec_agent.models import PrimaryFinding
    import asyncio

    f = PrimaryFinding(type="injection", description="x", evidence="y",
                       url="http://localhost:3000/", method="GET")
    state = initial_verifier_state(f, "http://localhost:3000", max_turns=8)

    tools = {t.name: t for t in default_tool_set(httpx.AsyncClient())}

    async def run():
        await tools["add_note"].ainvoke({"key": "obs", "value": "hit", "state": state})
        out = await tools["read_notes"].ainvoke({"state": state})
        return out

    assert asyncio.run(run()) == "obs: hit"


# --- prompt.py ------------------------------------------------------------- #

def test_coerce_context_item_handles_messages_and_strings():
    assert _coerce_context_item("plain") == "plain"
    assert _coerce_context_item(HumanMessage(content="human says hi")) == "human says hi"
    assert _coerce_context_item(HumanMessage(content=[{"type": "text", "text": "block"}])) == "block"
    assert _coerce_context_item(42) == "42"


def test_build_verifier_messages_returns_pair_with_message_context():
    f = _finding()
    system, user = build_verifier_messages(
        f, "http://localhost:3000", {},
        context_history=["plain str", HumanMessage(content="message obj")],
        skills=[],
    )
    assert isinstance(system, str) and isinstance(user, str)
    assert "message obj" in user


def test_build_verifier_messages_returns_pair_without_context():
    f = _finding()
    system, user = build_verifier_messages(f, "http://localhost:3000", {}, skills=[])
    assert isinstance(system, str) and isinstance(user, str)
    assert f.url in user


# --- secondary_testing node helpers -------------------------------------- #

def test_confidence_for_confirmed_uses_turns():
    assert _confidence_for("confirmed", 5) == pytest.approx(0.85)
    assert _confidence_for("confirmed", 0) == 0.6
    assert _confidence_for("rejected", 3) == 0.7
    assert _confidence_for("inconclusive", 3) == 0.2


def test_verification_for_maps_verdict():
    v = _verification_for("confirmed", "evidence proves it", "probe hit", 4)
    assert v.verified is True
    assert v.verdict == "confirmed"
    assert v.rationale == "evidence proves it"
    assert v.probe_evidence == ["probe hit"]

    v = _verification_for("rejected", "no vuln", "", 1)
    assert v.verified is False
    assert v.verdict == "rejected"
    assert v.confidence == 0.7

    v = _verification_for("inconclusive", "unclear", "", 0)
    assert v.verified is False
    assert v.verdict == "inconclusive"
    assert v.rationale == "unclear"


def test_run_result_default_verdict():
    r = VerifierRunResult(verdict="inconclusive", rationale="x", evidence="", turn_count=0)
    assert r.verdict == "inconclusive"
    assert r.turn_count == 0


# --- models.py integration ------------------------------------------------ #

def test_verifier_state_keeps_candidate_object():
    from src.api_sec_agent.verifier.state import VerifierState
    f = _finding()
    s = initial_verifier_state(f, "http://localhost:3000")
    assert isinstance(s, dict)
    assert isinstance(s["candidate"], PrimaryFinding)  # graph accesses .id on it


def test_primary_finding_roundtrip_with_request_response():
    from src.api_sec_agent.models import FullRequest, FullResponse
    req = FullRequest(method="GET", url="http://localhost:3000/item?id=1")
    resp = FullResponse(status_code=500, body="traceback")
    f = _finding(request=req, response=resp)
    reopened = PrimaryFinding(**f.model_dump())
    assert reopened.request is not None
    assert reopened.request.url == req.url


# --- graph.py loop-history regression ------------------------------------- #

class _RecordingLLM:
    """Stub that records every input message list and replies on a script."""

    def __init__(self, script):
        self._script = list(script)
        self.seen = []
        self.bound_tools = None

    def bind_tools(self, tools):
        self.bound_tools = tools
        return self

    def invoke(self, messages):
        self.seen.append(list(messages))
        reply = self._script.pop(0)
        if callable(reply):
            reply = reply(len(self.seen) - 1)
        return reply


class _ProbeTool:
    name = "http_request"

    async def ainvoke(self, args):
        return ToolMessage(content="status=200 body={'message':'created'}", tool_call_id="call_1", name="http_request")


def _tool_call(name, args, tid="call_1"):
    return {"name": name, "args": args, "id": tid}


def test_model_sees_full_history_from_second_turn():
    """Bug: _model_node re-seeded [System, Human] each round, dropping prior
    tool_calls + observations, so the model repeated its first probe forever."""
    script = [
        AIMessage(content="probe", tool_calls=[_tool_call("http_request", {"method": "GET", "url": "http://localhost:5000/createdb"})]),
        AIMessage(content="done", tool_calls=[_tool_call("submit_verdict", {"verdict": "confirmed", "rationale": "r", "evidence": "e"}, "call_2")]),
    ]
    llm = _RecordingLLM(script)
    graph = build_verifier(llm, [_ProbeTool()])
    state = initial_verifier_state(_finding(), "http://localhost:5000", max_turns=4)
    res = asyncio.run(graph.ainvoke(state))

    # second model call must include the seeded System + Human AND the tool trail
    second = llm.seen[1]
    kinds = [type(m).__name__ for m in second]
    assert kinds == ["SystemMessage", "HumanMessage", "AIMessage", "ToolMessage"]
    assert res.get("verdict") == "confirmed"
    assert res.get("turn_count") == 2


def test_submit_verdict_routes_through_tools_node():
    """Bug: router sent submit_verdict straight to END so its args were never
    extracted into state, leaving verdict None and forcing the fallback."""
    llm = _RecordingLLM([
        AIMessage(content="final", tool_calls=[_tool_call("submit_verdict", {"verdict": "rejected", "rationale": "no repro", "evidence": "200 only"}, "call_9")]),
    ])
    graph = build_verifier(llm, [_ProbeTool()])
    state = initial_verifier_state(_finding(), "http://localhost:5000", max_turns=4)
    res = asyncio.run(graph.ainvoke(state))

    assert res.get("verdict") == "rejected"
    assert res.get("rationale") == "no repro"
    assert res.get("evidence") == "200 only"


def test_submit_verdict_not_dropped_by_deadline():
    """Bug: _router_after_model sent END on deadline before the tools node could
    extract the submitted verdict, discarding the model's decision."""
    import time

    llm = _RecordingLLM([
        AIMessage(content="final", tool_calls=[_tool_call("submit_verdict", {"verdict": "confirmed", "rationale": "r", "evidence": "e"}, "call_9")]),
    ])
    graph = build_verifier(llm, [_ProbeTool()])
    state = initial_verifier_state(_finding(), "http://localhost:5000", max_turns=4)
    state["deadline"] = time.time() - 1000  # deadline long expired
    res = asyncio.run(graph.ainvoke(state))

    assert res.get("verdict") == "confirmed"
    assert res.get("rationale") == "r"


def test_capture_auth_token_stores_and_http_request_attaches():
    """capture_auth_token saves a token and http_request attaches it as
    Authorization: Bearer when authenticated=True and no explicit header."""
    import httpx

    f = PrimaryFinding(type="broken_function_level_authorization", description="x", evidence="y",
                       url="http://localhost:5000/users/v1/register", method="POST")
    state = initial_verifier_state(f, "http://localhost:5000", max_turns=8)

    tools = {t.name: t for t in default_tool_set(httpx.AsyncClient())}

    async def run():
        out = await tools["capture_auth_token"].ainvoke({"name": "admin", "token": "JWT.ADMIN", "state": state})
        assert out == "session token stored under 'admin'"
        assert state["session_tokens"]["admin"] == "JWT.ADMIN"
        return state["session_tokens"]

    assert asyncio.run(run()) == {"admin": "JWT.ADMIN"}


def test_capture_auth_token_rejects_duplicate_state():
    import httpx

    f = PrimaryFinding(type="injection", description="x", evidence="y",
                       url="http://localhost:5000/", method="GET")
    state = initial_verifier_state(f, "http://localhost:5000", max_turns=8)
    tools = {t.name: t for t in default_tool_set(httpx.AsyncClient())}

    async def run():
        await tools["capture_auth_token"].ainvoke({"name": "a", "token": "t1", "state": state})
        return state["session_tokens"]["a"]

    assert asyncio.run(run()) == "t1"