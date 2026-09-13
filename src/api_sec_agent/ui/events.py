from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from starlette.websockets import WebSocket, WebSocketState

logger = logging.getLogger(__name__)


class EventType(str, Enum):
    PIPELINE_STARTED = "pipeline_started"
    PIPELINE_COMPLETE = "pipeline_complete"
    NODE_STARTED = "node_started"
    NODE_COMPLETE = "node_complete"

    FFUF_STARTED = "ffuf_started"
    FFUF_RESULT = "ffuf_result"
    NUCLEI_STARTED = "nuclei_started"
    NUCLEI_RESULT = "nuclei_result"
    BROWSER_EXPLORING = "browser_exploring"
    BROWSER_RESULT = "browser_result"
    ENDPOINTS_DISCOVERED = "endpoints_discovered"

    SEQUENCES_DEDUCED = "sequences_deduced"
    SEQUENCE_SELECTED = "sequence_selected"

    STEP_EXECUTING = "step_executing"
    STEP_COMPLETE = "step_complete"
    FINDING = "finding"
    AUTH_ATTEMPT = "auth_attempt"

    VERIFICATION_STARTED = "verification_started"
    FINDING_VERIFIED = "finding_verified"
    FINDING_REFUTED = "finding_refuted"
    SKILL_MATCHED = "skill_matched"
    REPORT_READY = "report_ready"

    PROMPT_REQUEST = "prompt_request"
    PROMPT_RESPONSE = "prompt_response"

    LOG = "log"
    ERROR = "error"


class EventBroadcaster:
    async def send(self, event_type: EventType, data: dict[str, Any] | None = None) -> None:
        raise NotImplementedError

    async def request_prompt(
        self,
        text: str,
        kind: str = "text",
        options: list[str] | None = None,
    ) -> str:
        raise NotImplementedError


class NullBroadcaster(EventBroadcaster):
    async def send(self, event_type: EventType, data: dict[str, Any] | None = None) -> None:
        pass

    async def request_prompt(
        self,
        text: str,
        kind: str = "text",
        options: list[str] | None = None,
    ) -> str:
        return ""


class WebSocketBroadcaster(EventBroadcaster):
    def __init__(self, ws: WebSocket):
        self._ws = ws
        self._pending: dict[str, asyncio.Future[str]] = {}

    async def send(self, event_type: EventType, data: dict[str, Any] | None = None) -> None:
        if self._ws.client_state == WebSocketState.CONNECTED:
            payload = {
                "type": event_type.value,
                "data": data or {},
                "timestamp": datetime.now(UTC).isoformat(),
            }
            try:
                await self._ws.send_json(payload)
            except Exception:
                logger.debug("Failed to send event %s", event_type.value)

    async def request_prompt(
        self,
        text: str,
        kind: str = "text",
        options: list[str] | None = None,
    ) -> str:
        prompt_id = uuid.uuid4().hex[:12]
        future: asyncio.Future[str] = asyncio.get_event_loop().create_future()
        self._pending[prompt_id] = future

        await self.send(EventType.PROMPT_REQUEST, {
            "id": prompt_id,
            "text": text,
            "kind": kind,
            "options": options or [],
        })

        try:
            answer = await asyncio.wait_for(future, timeout=300)
        except TimeoutError:
            answer = ""
        finally:
            self._pending.pop(prompt_id, None)

        return answer

    def resolve_prompt(self, prompt_id: str, answer: str) -> None:
        future = self._pending.get(prompt_id)
        if future and not future.done():
            future.set_result(answer)
