from langgraph.graph import StateGraph, END, START
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.nodes.discovery import discovery_node
from src.api_sec_agent.nodes.sequencing import sequencing_node
from src.api_sec_agent.nodes.primary_testing import primary_testing_node

def create_graph() -> StateGraph:
    graph = StateGraph(AgentState)

    graph.add_node("discovery", discovery_node)
    graph.add_node("sequencing", sequencing_node)
    graph.add_node("primary_testing", primary_testing_node)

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
        lambda state: state["status"],
        {
            "done": END,
        }
    )

    return graph.compile()
