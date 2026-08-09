from langgraph.graph import StateGraph, END, START
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.nodes.discovery import discovery_node
from src.api_sec_agent.nodes.sequencing import sequencing_node
from src.api_sec_agent.nodes.primary_testing import primary_testing_node
from src.api_sec_agent.nodes.secondary_testing import secondary_testing_node
from src.api_sec_agent.nodes.reporting import reporting_node


def _has_candidates(state: AgentState) -> str:
    return "secondary_testing" if state.get("primary_findings") else "reporting"


def create_graph() -> StateGraph:
    graph = StateGraph(AgentState)

    graph.add_node("discovery", discovery_node)
    graph.add_node("sequencing", sequencing_node)
    graph.add_node("primary_testing", primary_testing_node)
    graph.add_node("secondary_testing", secondary_testing_node)
    graph.add_node("reporting", reporting_node)

    graph.add_edge(START, "discovery")
    graph.add_conditional_edges(
        "discovery",
        lambda state: state["status"],
        {
            "sequencing": "sequencing",
            "done": END,
        }
    )

    graph.add_conditional_edges(
        "sequencing",
        lambda state: state["status"],
        {
            "primary": "primary_testing",
            "done": END,
        }
    )

    graph.add_conditional_edges(
        "primary_testing",
        _has_candidates,
        {
            "secondary_testing": "secondary_testing",
            "reporting": "reporting",
        }
    )

    graph.add_edge("secondary_testing", "reporting")

    graph.add_conditional_edges(
        "reporting",
        lambda state: state["status"],
        {
            "done": END,
        }
    )

    return graph.compile()
