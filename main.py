import asyncio
import argparse
from src.api_sec_agent.graph import create_graph
from src.api_sec_agent.state import AgentState

async def run_discovery(target_url: str):
    print(f"Starting API Discovery on: {target_url}")
    
    graph = create_graph()
    
    initial_state: AgentState = {
        "target_url": target_url,
        "credentials": {},
        "discovered_endpoints": [],
        "skipped_endpoints": [],
        "workflow_sequence": [],
        "context_history": [],
        "primary_findings": [],
        "test_results": [],
        "report": "",
        "status": "discovery",
        "error": None,
    }
    
    result = await graph.ainvoke(initial_state)

    print("\n--- Discovery Complete ---")
    print(f"Found {len(result['discovered_endpoints'])} endpoints")
    for ep in result["discovered_endpoints"]:
        print(f"  {ep.method} {ep.url} - {ep.purpose}")

def main():
    parser = argparse.ArgumentParser(description="API Security Agent")
    parser.add_argument("--url", type=str, default="http://localhost:8888", help="Target URL")
    args = parser.parse_args()
    
    asyncio.run(run_discovery(args.url))


if __name__ == "__main__":
    main()