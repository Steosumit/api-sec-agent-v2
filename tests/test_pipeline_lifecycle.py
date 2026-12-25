import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

import main
from src.api_sec_agent.state import AgentState, initial_state, pipeline_outcome
from src.api_sec_agent.ui import server
from src.api_sec_agent.ui.events import EventType


def test_fresh_state():
    credentials = {"username": "example"}
    first = initial_state("example", credentials)
    second = initial_state("example", credentials)
    assert first.keys() == AgentState.__required_keys__
    assert first == second
    for key, value in first.items():
        if isinstance(value, (dict, list)):
            assert value is not second[key]


@pytest.mark.parametrize("changes, expected", [
    ({}, ("stopped", "No endpoints discovered")),
    ({"discovered_endpoints": [Mock()]}, ("stopped", "No workflow selected")),
    ({"discovered_endpoints": [Mock()], "workflow_sequence": [{}]}, ("finished", None)),
    ({"error": "failed setup"}, ("failed", "failed setup")),
])
def test_terminal_state(changes, expected):
    state = initial_state("example", {})
    state.update(status="done", **changes)
    assert pipeline_outcome(state) == expected


def test_cli_exception(monkeypatch, capsys):
    monkeypatch.setenv("MODE", "ui")
    monkeypatch.setattr(main, "create_graph", lambda: AsyncMock(ainvoke=AsyncMock(side_effect=RuntimeError("offline"))))
    assert asyncio.run(main.run_pipeline("example", {})) == "failed"
    output = capsys.readouterr().out
    assert "Pipeline failed: offline" in output
    assert "Pipeline Complete" not in output


@pytest.mark.parametrize("fail", [True, False])
def test_ui_terminal_event(monkeypatch, fail):
    events = AsyncMock()
    client = AsyncMock()
    monkeypatch.setattr(server, "load_llm", Mock())
    monkeypatch.setattr(server, "create_ws_prompt_tool", Mock())
    monkeypatch.setattr(server, "PlaywrightMCPClient", lambda: client)

    async def discovery(state, *args):
        if fail:
            raise RuntimeError("offline")
        state["status"] = "done"

    monkeypatch.setattr(server, "_run_discovery", discovery)
    asyncio.run(server._run_pipeline(events, "example", {}))
    client.stop.assert_awaited_once()
    calls = events.send.await_args_list
    assert [c.args[0] for c in calls].count(EventType.PIPELINE_COMPLETE) == 1
    event, data = calls[-1].args
    assert event == EventType.PIPELINE_COMPLETE
    assert data["outcome"] == ("failed" if fail else "stopped")
    assert data["error"] == ("offline" if fail else "No endpoints discovered")
