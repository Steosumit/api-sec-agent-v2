import asyncio
import json
import logging
import os
import signal
from typing import Any, get_type_hints

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field, create_model

logger = logging.getLogger(__name__)


_JSON_TYPE_MAP = {
    "string": str,
    "number": float,
    "integer": int,
    "boolean": bool,
    "array": list,
    "object": dict,
    "null": type(None),
}


def _json_schema_to_pydantic(name: str, schema: dict) -> type[BaseModel]:
    properties = schema.get("properties", {}) if schema else {}
    required = schema.get("required", [])
    fields = {}
    for prop_name, prop_schema in properties.items():
        json_type = prop_schema.get("type", "string")
        py_type = _JSON_TYPE_MAP.get(json_type, str)
        if json_type == "array":
            items = prop_schema.get("items", {})
            item_type = _JSON_TYPE_MAP.get(items.get("type", "string"), str)
            py_type = list[item_type]
        description = prop_schema.get("description", "")
        default = ... if prop_name in required else None
        fields[prop_name] = (py_type, Field(default=default, description=description))
    return create_model(f"{name}_args", **fields, __base__=BaseModel)


class PlaywrightMCPClient:
    """Manages lifecycle of @playwright/mcp stdio server and provides LangChain tool bindings."""

    def __init__(self, command: str = "npx", args: list[str] | None = None):
        self.command = command
        self.args = args or ["@playwright/mcp"]
        self._process: asyncio.subprocess.Process | None = None
        self._request_id: int = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._reader_task: asyncio.Task | None = None
        self._stderr_task: asyncio.Task | None = None
        self._tool_definitions: list[dict] = []
        self._mcp_pid: int | None = None

    @property
    def pid(self) -> int | None:
        return self._mcp_pid

    def has_tool(self, name: str) -> bool:
        return any(t_def.get("name") == name for t_def in self._tool_definitions)

    async def start(self) -> None:
        self._process = await asyncio.create_subprocess_exec(
            self.command, *self.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        self._mcp_pid = self._process.pid

        self._reader_task = asyncio.create_task(self._read_responses())
        self._stderr_task = asyncio.create_task(self._read_stderr())

        init_result = await self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "api-sec-agent", "version": "0.1.0"},
        })
        logger.debug("Initialized: %s", init_result)

        await self._send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

        tools_result = await self._request("tools/list", {})
        self._tool_definitions = tools_result.get("tools", [])
        logger.info("Playwright MCP started with %d tools", len(self._tool_definitions))

    async def stop(self) -> None:
        self._reader_task.cancel()
        self._stderr_task.cancel()
        for t in (self._reader_task, self._stderr_task):
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass

        if self._process and self._process.returncode is None:
            pgid = self._process.pid
            try:
                os.killpg(pgid, signal.SIGTERM)
                await asyncio.wait_for(self._process.wait(), timeout=5)
            except (ProcessLookupError, asyncio.TimeoutError):
                try:
                    os.killpg(pgid, signal.SIGKILL)
                    await self._process.wait()
                except ProcessLookupError:
                    pass

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> str:
        result = await self._request("tools/call", {"name": name, "arguments": arguments or {}})
        content = result.get("content", [])
        texts = [item.get("text", "") for item in content if item.get("type") == "text"]
        return "\n".join(texts) if texts else json.dumps(content)

    async def call_tool_with_retry(
        self, name: str, arguments: dict[str, Any] | None = None,
        timeout: float = 5.0, retries: int = 3,
    ) -> str:
        last_error = None
        for attempt in range(retries):
            try:
                return await asyncio.wait_for(
                    self.call_tool(name, arguments),
                    timeout=timeout,
                )
            except asyncio.TimeoutError:
                last_error = f"Timeout ({timeout}s) on attempt {attempt + 1}/{retries}"
                logger.warning("%s: %s(%s)", last_error, name, arguments)
            except Exception as e:
                last_error = str(e)
                logger.warning("Error on attempt %d/%d for %s(%s): %s",
                               attempt + 1, retries, name, arguments, e)
        raise RuntimeError(f"Tool {name} failed after {retries} retries: {last_error}")

    def get_langchain_tools(self) -> list[StructuredTool]:
        tools = []
        for tool_def in self._tool_definitions:
            name = tool_def["name"]
            input_schema = tool_def.get("inputSchema", {})
            args_schema = _json_schema_to_pydantic(name, input_schema)
            tools.append(StructuredTool.from_function(
                name=name,
                description=tool_def.get("description", ""),
                args_schema=args_schema,
                coroutine=self._create_tool_fn(name),
            ))
        return tools

    def _create_tool_fn(self, tool_name: str):
        async def tool_fn(**kwargs: Any) -> str:
            return await self.call_tool(tool_name, kwargs)
        tool_fn.__name__ = tool_name
        return tool_fn

    async def _request(self, method: str, params: dict, timeout: float = 10.0) -> dict:
        self._request_id += 1
        request_id = self._request_id
        future = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future

        await self._send({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        })

        response = await asyncio.wait_for(future, timeout=timeout)
        if "error" in response:
            raise RuntimeError(f"MCP error in {method}: {response['error']}")
        return response.get("result", {})

    async def _send(self, message: dict) -> None:
        if self._process and self._process.stdin:
            line = json.dumps(message) + "\n"
            self._process.stdin.write(line.encode())
            await self._process.stdin.drain()

    async def _read_responses(self) -> None:
        while self._process and self._process.stdout and not self._process.stdout.at_eof():
            line = await self._process.stdout.readline()
            if not line:
                break
            try:
                message = json.loads(line.decode())
            except json.JSONDecodeError:
                continue

            msg_id = message.get("id")
            if msg_id is not None and msg_id in self._pending:
                future = self._pending.pop(msg_id)
                if not future.done():
                    future.set_result(message)

    async def _read_stderr(self) -> None:
        while self._process and self._process.stderr and not self._process.stderr.at_eof():
            line = await self._process.stderr.readline()
            if line:
                logger.info("[playwright-mcp] %s", line.decode().rstrip())
