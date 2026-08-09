from __future__ import annotations

import logging

from langchain_core.tools import StructuredTool

from src.api_sec_agent.ui.events import EventBroadcaster

logger = logging.getLogger(__name__)


def create_ws_prompt_tool(broadcaster: EventBroadcaster) -> StructuredTool:
    async def _prompt_user(prompt: str) -> str:
        logger.info("Prompting user: %s", prompt[:80])
        return await broadcaster.request_prompt(text=prompt, kind="text")

    return StructuredTool.from_function(
        name="prompt_user",
        description="Ask the user a question and get their typed response. Use when you need credentials, registration details, or decisions.",
        coroutine=_prompt_user,
    )
