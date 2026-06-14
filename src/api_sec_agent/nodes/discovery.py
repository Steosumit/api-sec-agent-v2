import json
import logging
from browser_use import Agent
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.llm import load_browser_use_llm, load_task_config
from src.api_sec_agent.models import EndpointInfo


async def discovery_node(state: AgentState) -> dict:
    llm = load_browser_use_llm()
    
    task = load_task_config("discovery", target_url=state["target_url"])
    
    agent = Agent(
        task=task,
        llm=llm,
        max_actions_per_step=15,
        use_vision=True,
    )
    
    # Rune the browser use external agent
    history = await agent.run(max_steps=30)
    
    # Parse endpoints from agent history
    endpoints = []
    if history.is_done():  # is_done is returned from browser_use agent
        result_text = history.final_result()
        try:
            # Try to extract JSON from result
            parsed = json.loads(result_text)
            if isinstance(parsed, list):
                for ep in parsed:
                    endpoints.append(EndpointInfo(
                        url=ep.get("url", ""),
                        method=ep.get("method", "GET"),
                        purpose=ep.get("purpose", ep.get("description", ""))
                    ))
        except (json.JSONDecodeError, TypeError):
            # Fallback: try to extract from markdown/text
            logging.error("Failed to parse JSON from agent result. Result was: %s", result_text)
    
    return {
        "discovered_endpoints": endpoints,
        "status": "sequencing" if endpoints else "done"
    }
