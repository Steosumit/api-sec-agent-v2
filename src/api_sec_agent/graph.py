from langgraph.graph import StateGraph, END, START
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.nodes.discovery import discovery_node

def create_graph() -> StateGraph:
    graph = StateGraph(AgentState)
    
    # Add nodes
    graph.add_node("discovery", discovery_node)
    
    # Add edges

    graph.add_edge(START, "discovery")
    graph.add_conditional_edges(
        "discovery",
        lambda state: state["status"],  # loop determining contition
        
        # IMP: Maybe needed to change later if the architecture is changed
        {
            "sequencing": END,  # Will connect to sequencing node later
            "done": END,
        }
    )
    
    return graph.compile()