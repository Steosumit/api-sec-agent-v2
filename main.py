import os
import argparse
import time
import socket
import subprocess
import atexit
import yaml
from decouple import config
from crewai import Agent, Task, Crew, LLM
from crewai.mcp import MCPServerHTTP
from src.api_sec_agent.models import EndpointRegistry
from src.api_sec_agent.prompt_tool import PromptUserTool
import src.api_sec_agent.mcp_loader as mcp_loader


# FIX for Mistral API to work
# Drop unsupported params (e.g. cache_breakpoint) for Mistral API
os.environ["LITELLM_DROP_PARAMS"] = "true"
# Patch: Mistral doesn't support cache_breakpoint in messages
import crewai.llms.cache as _cache
_cache.mark_cache_breakpoint = lambda msg: msg
_cache.strip_cache_breakpoint = lambda msg: None

# Rate limiter — ensures minimum gap between LLM calls
_last_llm_call = 0.0

def rate_limiter():
    global _last_llm_call
    now = time.time()
    elapsed = now - _last_llm_call
    min_interval = 10.0
    if elapsed < min_interval:
        time.sleep(min_interval - elapsed)
    _last_llm_call = time.time()

# Persistent Playwright MCP server manager
_playwright_process: subprocess.Popen | None = None
_playwright_port: int = 0

def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('', 0))
        return s.getsockname()[1]

def start_playwright_server() -> int:
    global _playwright_process, _playwright_port
    _playwright_port = _find_free_port()
    print(f"Starting Playwright MCP server on port {_playwright_port}...")
    _playwright_process = subprocess.Popen(
        ["npx", "-y", "@playwright/mcp@latest",
         "--port", str(_playwright_port),
         "--headless",
         "--shared-browser-context"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    atexit.register(stop_playwright_server)
    # Wait for the server to be ready — poll TCP connection
    for _ in range(30):
        try:
            with socket.create_connection(("localhost", _playwright_port), timeout=2):
                print("Playwright MCP server is ready.")
                return _playwright_port
        except Exception:
            time.sleep(1)
    raise RuntimeError("Playwright MCP server failed to start within 30 seconds")

def stop_playwright_server():
    global _playwright_process
    if _playwright_process is not None:
        print("Stopping Playwright MCP server...")
        _playwright_process.terminate()
        try:
            _playwright_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _playwright_process.kill()
            _playwright_process.wait()
        _playwright_process = None

# Load environment variables
NVIDIA_API_KEY = config('NVIDIA_NIM_API_KEY')
MISTRAL_API_KEY = config('MISTRAL_API_KEY')

def load_yaml(file_path):
    with open(file_path, 'r') as f:
        return yaml.safe_load(f)

def load_llm(agent_name: str):
    if agent_name == "discovery_agent":
        llm = LLM(
            model="mistral/mistral-large-latest",
            temperature=0.1,
            api_key=MISTRAL_API_KEY,
            drop_params=True,
        )
    return llm

def run_discovery(target_url: str):
    print(f"Starting API Discovery on: {target_url}")
    
    # Load configurations
    agents_config = load_yaml('config/agents.yaml')
    tasks_config = load_yaml('config/tasks.yaml')
    
    # Load LLM
    llm = load_llm("discovery_agent")
    
    # Start persistent Playwright MCP server
    port = start_playwright_server()
    mcp_playwright = MCPServerHTTP(url=f"http://localhost:{port}/mcp")
    
    # Load stdio-based MCP servers (non-browser ones)
    extra_mcps = mcp_loader.load_mcp_servers()
    
    # Create the Discovery Agent
    agent_config = agents_config['discovery_agent']
    discovery_agent = Agent(
        role=agent_config['role'],
        goal=agent_config['goal'],
        backstory=agent_config['backstory'],
        llm=llm,
        tools=[PromptUserTool()],
        mcps=[mcp_playwright, *extra_mcps],
        request_within_rpm_limit=rate_limiter,
        verbose=True
    )
    
    try:
        # Create the Discovery Task
        task_config = tasks_config['browser_discovery_task']
        discovery_task = Task(
            description=task_config['description'].format(target_url=target_url),
            expected_output=task_config['expected_output'],
            agent=discovery_agent,
            output_pydantic=EndpointRegistry
        )
        
        # Create and Run the Crew
        discovery_crew = Crew(
            agents=[discovery_agent],
            tasks=[discovery_task],
            verbose=True
        )
        
        result = discovery_crew.kickoff()
        
        print("\n--- Discovery Complete ---")
        if hasattr(result, 'pydantic') and result.pydantic:
            print("Structured Pydantic Output:")
            print(result.pydantic.model_dump_json(indent=2))
        else:
            print("Raw Output (Failed to parse as Pydantic):")
            print(result.raw)
    finally:
        stop_playwright_server()

def main():
    parser = argparse.ArgumentParser(description="API Security Agent")
    parser.add_argument("--url", type=str, default="http://example.com", help="Target URL to discover APIs")
    args = parser.parse_args()
    
    run_discovery(args.url)

if __name__ == "__main__":
    main()
