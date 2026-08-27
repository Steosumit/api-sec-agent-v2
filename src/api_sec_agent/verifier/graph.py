"""Manual StateGraph for the per-candidate verifier loop.

verifier (LLM w/ tools bound) ―router1―▶ tools node ―router2―▶ verifier
        ▲                                        │                  │
        └────────────────────────────────────────┘                  ▼
                                                                    END

router1: submit_verdict present → extract → END;  no tool_calls → END(inconclusive);
         else → tools.
router2: turn_count >= max_turns (or past deadline) → END; else → verifier.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any

from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langgraph.graph import END, START, StateGraph

from src.api_sec_agent.telemetry import log_llm_interaction
from src.api_sec_agent.verifier.prompt import build_verifier_messages
from src.api_sec_agent.verifier.skills import index_match
from src.api_sec_agent.verifier.state import VerifierState

logger = logging.getLogger(__name__)

_SUBMIT_TOOL = "submit_verdict"

_VERDICT_VALUES = ("confirmed", "rejected", "inconclusive")


def coerce_verdict(value: Any) -> str:
    if value in _VERDICT_VALUES:
        return value
    s = str(value or "").strip().lower()
    if "confirm" in s or "true_positive" in s:
        return "confirmed"
    if "reject" in s or "false_positive" in s or "refute" in s:
        return "rejected"
    return "inconclusive"


def _parse_args(tc: dict[str, Any]) -> dict[str, Any]:
    args = tc.get("args") or {}
    if isinstance(args, str):
        try:
            return json.loads(args) or {}
        except json.JSONDecodeError:
            return {}
    return dict(args)


def _model_node(state: VerifierState, llm: Any, config: Any = None) -> dict[str, Any]:
    messages = list(state.get("messages") or [])
    built = False
    if not any(isinstance(m, HumanMessage) for m in messages):
        skill = state.get("skill")
        if skill is None:
            try:
                skill = index_match(state["candidate"])
            except Exception:  # noqa: BLE001 — loader must never crash the verifier
                skill = None
        system, user = build_verifier_messages(
            candidate=state["candidate"],
            target_url=state.get("target_url", ""),
            auth_headers=state.get("auth_headers", {}),
            context_history=state.get("context_history"),
            known_endpoints=state.get("known_endpoints"),
            skill=skill,
        )
        messages = [SystemMessage(content=system), HumanMessage(content=user)]
        built = True
    turn = state.get("turn_count", 0)
    try:
        response: BaseMessage = llm.invoke(messages, config=config)
    except TypeError:
        response: BaseMessage = llm.invoke(messages)
    except Exception as e:  # noqa: BLE001
        logger.exception("Verifier model call failed")
        log_llm_interaction(
            source="verify.model",
            system_prompt=next((m.content for m in messages if isinstance(m, SystemMessage)), ""),
            human_prompt=repr([m.content for m in messages if not isinstance(m, SystemMessage)]),
            raw_response=f"MODEL CALL ERROR: {e}",
            parsed_ok=False,
            error=str(e),
            canonical_output="",
            tool_calls=None,
            turn=turn,
        )
        raise
    tool_calls = getattr(response, "tool_calls", None) or []
    log_llm_interaction(
        source="verify.model",
        system_prompt=next((m.content for m in messages if isinstance(m, SystemMessage)), ""),
        human_prompt=repr([m.content for m in messages if not isinstance(m, SystemMessage)]),
        raw_response=str(response.content),
        parsed_ok=bool(tool_calls or response.content),
        canonical_output="",
        tool_calls=[{"name": tc.get("name"), "args": tc.get("args")} for tc in tool_calls],
        turn=turn,
    )
    # Persist the seeded System/Human messages into state so subsequent turns
    # keep the full conversation (own tool calls + observations) instead of
    # re-seeding a fresh, history-less prompt each round.
    if built:
        return {"messages": messages + [response]}
    return {"messages": [response]}


def _router_after_model(state: VerifierState) -> str:
    last = (state.get("messages") or [])[-1] if state.get("messages") else None
    if not isinstance(last, AIMessage):
        return END
    tool_calls = getattr(last, "tool_calls", None) or []
    if not tool_calls:
        return END
    # A submitted verdict MUST reach the tools node so its args are extracted,
    # even if the deadline has passed — otherwise we throw away the decision.
    if any(_parse_args(tc).get("verdict") for tc in tool_calls if tc.get("name") == _SUBMIT_TOOL):
        return "tools"
    deadline = state.get("deadline")
    if deadline and datetime.now(timezone.utc).timestamp() > deadline:
        logger.info("Verifier deadline exceeded for %s", state["candidate"].id)
        return END
    # submit_verdict must still flow through the tools node so its verdict/
    # rationale/evidence args get extracted into state (see _tools_node).
    return "tools"


async def _tools_node(state: VerifierState, tools_by_name: dict[str, Any], config: Any = None) -> dict[str, Any]:
    last = (state.get("messages") or [])[-1]
    tool_calls = getattr(last, "tool_calls", None) or []

    submitted: dict[str, Any] | None = None
    to_execute: list[dict[str, Any]] = []
    tool_msgs: list[BaseMessage] = []

    for tc in tool_calls:
        name = tc.get("name") or ""
        args = _parse_args(tc)
        if name == _SUBMIT_TOOL:
            submitted = coerce_verdict(args.get("verdict"))
            tool_msgs.append(ToolMessage(
                content=f"verdict={submitted} accepted",
                tool_call_id=tc.get("id", ""),
                name=name,
            ))
        elif name in tools_by_name:
            to_execute.append(tc)

    if to_execute:
        for tc in to_execute:
            name = tc.get("name") or ""
            tool_instance = tools_by_name.get(name)
            if tool_instance is None:
                continue
            args = _parse_args(tc)
            args["state"] = state  # inject graph state for InjectedState params
            try:
                result = await tool_instance.ainvoke(args, config=config)
                content = str(result)
            except TypeError:
                result = await tool_instance.ainvoke(args)
                content = str(result)
            except Exception as e:  # noqa: BLE001
                logger.warning("Tool execution failed: %s", e)
                content = f"TOOL ERROR: {e}"
            tool_msgs.append(ToolMessage(
                content=content,
                tool_call_id=tc.get("id", ""),
                name=name,
            ))

    outcome: dict[str, Any] = {
        "messages": tool_msgs,
        "turn_count": state.get("turn_count", 0) + 1,
    }
    if isinstance(submitted, str):
        outcome["verdict"] = submitted
        outcome["rationale"] = str((_parse_args(next(
            (tc for tc in tool_calls if tc.get("name") == _SUBMIT_TOOL), {}
        ))).get("rationale") or "")
        outcome["evidence"] = str(_parse_args(next(
            (tc for tc in tool_calls if tc.get("name") == _SUBMIT_TOOL), {}
        )).get("evidence") or "")
    return outcome


def _router_after_tools(state: VerifierState) -> str:
    if state.get("verdict"):
        return END
    if state.get("turn_count", 0) >= state.get("max_turns", 8):
        return END
    return "verifier"


def build_verifier(llm: Any, tools: list[Any]) -> Any:
    llm = llm.bind_tools(tools)
    tools_by_name = {t.name: t for t in tools}
    graph = StateGraph(VerifierState)

    async def tools_node(state: VerifierState, config: Any = None) -> dict[str, Any]:
        return await _tools_node(state, tools_by_name, config)

    graph.add_node("verifier", lambda state, config=None: _model_node(state, llm, config=config))
    graph.add_node("tools", tools_node)

    graph.add_edge(START, "verifier")
    graph.add_conditional_edges("verifier", _router_after_model, {
        "tools": "tools",
        END: END,
    })
    graph.add_conditional_edges("tools", _router_after_tools, {
        "verifier": "verifier",
        END: END,
    })
    return graph.compile()