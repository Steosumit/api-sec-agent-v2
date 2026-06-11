import json
import os
from crewai.mcp import MCPServerStdio, MCPServerHTTP, MCPServerSSE

def load_mcp_servers(config_path: str = "config/mcp_servers.json") -> list:
    """Returns a list of mcp server instances"""


    if not os.path.exists(config_path):
        print(f"Warning: MCP config not found at {config_path}")
        return []
        
    with open(config_path, "r") as f:
        config = json.load(f)
        
    mcp_servers = []
    
    servers_config = config.get("mcpServers", {})
    
    for server_name, server_info in servers_config.items():
        server_type = server_info.get("type", "stdio").lower()
        
        if server_type == "stdio":
            command = server_info.get("command")
            args = server_info.get("args", [])
            env = server_info.get("env", None)
            
            mcp_server = MCPServerStdio(
                command=command,
                args=args,
                env=env
            )
            mcp_servers.append(mcp_server)
            print(f"Loaded MCP Stdio Server: {server_name}")
            
        elif server_type == "http":
            url = server_info.get("url")
            headers = server_info.get("headers", None)
            
            mcp_server = MCPServerHTTP(
                url=url,
                headers=headers
            )
            mcp_servers.append(mcp_server)
            print(f"Loaded MCP HTTP Server: {server_name}")
            
        elif server_type == "sse":
            url = server_info.get("url")
            headers = server_info.get("headers", None)
            
            mcp_server = MCPServerSSE(
                url=url,
                headers=headers
            )
            mcp_servers.append(mcp_server)
            print(f"Loaded MCP SSE Server: {server_name}")
            
        else:
            print(f"Unknown MCP server type: {server_type} for {server_name}")
            
    return mcp_servers
