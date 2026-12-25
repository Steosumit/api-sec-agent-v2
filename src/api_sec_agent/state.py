from typing import TypedDict, Annotated
from langgraph.graph.message import add_messages
from src.api_sec_agent.models import EndpointInfo

# IMP: maybe later we need to edit this to strict schemas
class AgentState(TypedDict):
    target_url: str
    credentials: dict[str, str]
    discovered_endpoints: list[EndpointInfo]
    skipped_endpoints: list[EndpointInfo]
    workflow_sequence: list[dict]
    context_history: Annotated[list[str], add_messages]
    primary_findings: list[dict]
    verified_findings: list[dict]
    auth_headers: dict[str, str]
    test_results: list[dict]
    report: str
    report_html: str
    status: str
    error: str | None


def initial_state(target_url: str, credentials: dict[str, str]) -> AgentState:
    return {
        "target_url": target_url,
        "credentials": credentials.copy(),
        "discovered_endpoints": [],
        "skipped_endpoints": [],
        "workflow_sequence": [],
        "context_history": [],
        "primary_findings": [],
        "verified_findings": [],
        "auth_headers": {},
        "test_results": [],
        "report": "",
        "report_html": "",
        "status": "discovery",
        "error": None,
    }


def pipeline_outcome(state: AgentState) -> tuple[str, str | None]:
    """Classify a terminal state. Early exits also use the graph status 'done'."""
    if state.get("error"):
        return "failed", state["error"]
    if not state["discovered_endpoints"]:
        return "stopped", "No endpoints discovered"
    if not state["workflow_sequence"]:
        return "stopped", "No workflow selected"
    if state["status"] != "done":
        return "failed", f"Unexpected final stage: {state['status']}"
    return "finished", None
