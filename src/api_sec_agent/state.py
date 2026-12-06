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
