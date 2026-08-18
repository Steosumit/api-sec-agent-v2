"""LangChain callback adapter that emits ReAct-loop phase records to telemetry."""

import json
import re
import time
from typing import Any

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import BaseMessage

from src.api_sec_agent.telemetry import log_llm_interaction, log_loop_record


class VerificationLoopCallback(BaseCallbackHandler):
    """Records contextualize/command/tool_call/observe/verdict phases for a
    single verifier run keyed by finding_id.

    Also emits a detailed ``verify.loop`` record per ReAct model call to the
    LLM telemetry file (prompts sent, raw response, exact tool calls).

    Wire via graph config: graph.invoke(state, {"callbacks": [handler]}).
    """

    def __init__(self, finding_id: str):
        self.finding_id = finding_id
        self._tool_start: dict[str, float] = {}
        self._turn = 0
        self._pending: dict[str, Any] | None = None

    # ---- command / model ----------------------------------------------- ##
    def on_chat_model_start(self, serialized, messages, *, run_id=None, parent_run_id=None, **kwargs) -> None:
        self._flush_llm_record()
        self._turn += 1
        self._pending = {
            "system_prompt": _first_message(messages, "system"),
            "human_prompt": _render_messages(messages),
            "raw_response": "",
            "tool_calls": [],
        }
        self._emit(
            "command",
            tool="model",
            observation=_summarize_messages(messages),
            extra={"turn": self._turn},
        )

    def on_chat_model_end(self, output, *, run_id=None, parent_run_id=None, **kwargs) -> None:
        if self._pending is None:
            return
        self._pending["raw_response"] = str(getattr(output, "content", "") or "")[:4000]
        self._pending["tool_calls"] = [
            _tool_call_dict(tc) for tc in (getattr(output, "tool_calls", None) or [])
        ]

    # ---- tool calls / observation ------------------------------------- ##
    def on_tool_start(self, serialized: dict[str, Any], input_str: str, *, run_id=None, parent_run_id=None, **kwargs) -> None:
        self._tool_start[run_id] = time.monotonic()
        name = serialized.get("name") or "?"
        self._emit(
            "tool_call",
            tool=name,
            observation=None,
            args=_safe_args(input_str),
            extra={"turn": self._turn},
        )

    def on_tool_end(self, output: str, *, run_id=None, parent_run_id=None, **kwargs) -> None:
        start = self._tool_start.pop(run_id, None)
        ms = int((time.monotonic() - start) * 1000) if start is not None else None
        status, is_error = _extract_status(output)
        self._emit(
            "observe",
            tool=None,
            observation=_clip_obs(output),
            ms=ms,
            extra={"status": status, "error": is_error, "turn": self._turn},
        )
        if self._pending is not None:
            for call in self._pending["tool_calls"]:
                if call.get("observation") is None:
                    call["observation"] = _clip_obs(output)
                    break

    # ---- verdict hints ------------------------------------------------ ##
    def on_chain_end(self, outputs, *, run_id=None, parent_run_id=None, **kwargs) -> None:
        if isinstance(outputs, dict) and outputs.get("verdict"):
            self._emit("verdict", observation=str(outputs.get("verdict")))

    def flush(self) -> None:
        """Write any buffered verify.loop record (e.g. the final turn)."""
        self._flush_llm_record()

    def _flush_llm_record(self) -> None:
        if self._pending is None:
            return
        record = self._pending
        self._pending = None
        log_llm_interaction(
            source="verify.loop",
            system_prompt=record["system_prompt"],
            human_prompt=record["human_prompt"],
            raw_response=record["raw_response"],
            parsed_ok=True,
            tool_calls=record["tool_calls"] or None,
            turn=self._turn,
        )

    def _emit(self, phase: str, **kw) -> None:
        log_loop_record(phase=phase, finding_id=self.finding_id, **kw)


def _tool_call_dict(tc: Any) -> dict[str, Any]:
    """Normalize a ToolCall (object or dict) to a serializable dict."""
    if isinstance(tc, dict):
        return {
            "tool": tc.get("name"),
            "args": _clip_dict(tc.get("args"), limit=1500),
            "observation": None,
        }
    return {
        "tool": getattr(tc, "name", None),
        "args": _clip_dict(getattr(tc, "args", None), limit=1500),
        "observation": None,
    }


def _clip_dict(value: Any, limit: int) -> Any:
    if value is None:
        return None
    try:
        text = json.dumps(value, default=str)[:limit]
    except (TypeError, ValueError):
        return str(value)[:limit]
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def _first_message(messages: list[Any], role: str) -> str:
    """Return content of the first message whose type name starts with role.
    Handles langchain's List[List[BaseMessage]] nesting from on_chat_model_start."""
    flat = messages
    if messages and isinstance(messages[0], list):
        flat = messages[0]
    if not flat:
        return ""
    for m in flat:
        kind = type(m).__name__.lower()
        if kind.startswith(role):
            content = str(getattr(m, "content", "") or "")
            return content[:4000]
    return ""


def _render_messages(messages: list[Any], limit: int = 6) -> str:
    """Render the actual content of the messages sent to the model.
    Handles langchain's List[List[BaseMessage]] nesting from on_chat_model_start."""
    flat = messages
    if messages and isinstance(messages[0], list):
        flat = messages[0]
    if not flat:
        return ""
    lines: list[str] = []
    for m in flat[-limit:]:
        kind = type(m).__name__
        content = str(getattr(m, "content", "") or "")
        lines.append(f"[{kind}] {content[:600]}")
    return "\n".join(lines)[:6000]


def _summarize_messages(messages: list[BaseMessage]) -> str:
    """Compact prompt summary for the command phase (never the full text).
    Handles langchain's List[List[BaseMessage]] nesting from on_chat_model_start."""
    flat = messages
    if messages and isinstance(messages[0], list):
        flat = messages[0]
    if not flat:
        return "messages=0"
    parts: list[str] = []
    for m in flat[-8:]:
        role = type(m).__name__.removesuffix("Message").lower() or "unknown"
        content = getattr(m, "content", "")
        text = str(content)
        if not text:
            text = json.dumps(getattr(m, "tool_calls", None) or {})[:200]
        parts.append(f"{role}={len(text)}ch")
    return f"messages={len(messages)} tail=[{' '.join(parts)}]"


def _safe_args(input_str: str) -> dict | None:
    """Parse tool args into structured fields for analysis, keep raw too."""
    if not input_str:
        return None
    out: dict[str, Any] = {"raw": input_str[:1000]}
    try:
        data = json.loads(input_str)
        if isinstance(data, dict):
            for key in ("method", "url", "authenticated", "body", "key", "new_id", "headers"):
                if key in data:
                    out[key] = data[key]
    except (json.JSONDecodeError, TypeError):
        pass
    return out


_STATUS_RE = re.compile(r"status=(\d{3})")


def _extract_status(output: str) -> tuple[int | None, bool]:
    """Return (http status or None, whether the call errored)."""
    if not output:
        return None, False
    m = _STATUS_RE.search(output)
    if m:
        return int(m.group(1)), False
    return None, "REQUEST_FAILED" in output or "TOOL ERROR" in output


def _clip_obs(output: str) -> str | None:
    if not output:
        return None
    return output[:4000]