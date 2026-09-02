"""VerifierState — per-candidate LangGraph state for the secondary testing agent."""

from typing import Annotated, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages

from src.api_sec_agent.models import PrimaryFinding
from src.api_sec_agent.skills import Skill
from src.api_sec_agent.verifier.prompt import _coerce_context_item
from src.api_sec_agent.verifier.types import DEFAULT_MAX_TURNS


class VerifierState(TypedDict):
    candidate: PrimaryFinding
    messages: Annotated[list[AnyMessage], add_messages]
    turn_count: int
    max_turns: int
    notes: dict[str, str]
    session_tokens: dict[str, str]
    verdict: str | None
    rationale: str | None
    evidence: str | None
    observed_output: str
    target_url: str
    auth_headers: dict[str, str]
    context_history: list[str]
    known_endpoints: list[str]
    deadline: float | None
    skills: list[Skill]


def initial_verifier_state(
    candidate: PrimaryFinding,
    target_url: str,
    auth_headers: dict[str, str] | None = None,
    context_history: list[str] | None = None,
    known_endpoints: list[str] | None = None,
    max_turns: int = DEFAULT_MAX_TURNS,
    deadline: float | None = None,
    skills: list[Skill] | None = None,
) -> VerifierState:
    return {
        "candidate": candidate,
        "messages": [],
        "turn_count": 0,
        "max_turns": max_turns,
        "notes": {},
        "session_tokens": {},
        "verdict": None,
        "rationale": None,
        "evidence": None,
        "observed_output": "",
        "target_url": target_url,
        "auth_headers": dict(auth_headers or {}),
        "context_history": [_coerce_context_item(s) for s in (context_history or [])],
        "known_endpoints": [str(e) for e in (known_endpoints or [])],
        "deadline": deadline,
        "skills": list(skills or []),
    }
