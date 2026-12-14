import logging
from typing import Any
from urllib.parse import urlparse

from langchain_core.messages import HumanMessage, SystemMessage
from src.api_sec_agent.core.prompt_loader import get_prompt
from src.api_sec_agent.telemetry import log_workflow_sequence
from src.api_sec_agent.state import AgentState
from src.api_sec_agent.llm import load_llm
from src.api_sec_agent.llm_output import parse_sequencing
from src.api_sec_agent.models import SequencingOutput, SequencingStep, WorkflowSequence, WorkflowStep
from src.api_sec_agent.prompt_tool import create_prompt_user_tool
from src.api_sec_agent.telemetry import log_llm_interaction

logger = logging.getLogger(__name__)

# Helper functions
def _get_base_url(state: AgentState) -> str:
    for ep in state.get("discovered_endpoints", []):
        try:
            parsed = urlparse(ep.url)
            if parsed.netloc:
                return f"{parsed.scheme}://{parsed.netloc}"
        except Exception:
            continue
    return state.get("target_url", "")


def _resolve_url(path_or_url: str, base_url: str) -> str:
    if path_or_url.startswith(("http://", "https://")):
        return path_or_url
    if base_url:
        return base_url.rstrip("/") + "/" + path_or_url.lstrip("/")
    return path_or_url


def _format_endpoints_for_prompt(state: AgentState) -> str:
    lines = []
    for ep in state["discovered_endpoints"]:
        lines.append(f"[{ep.method}] {ep.url}  —  {ep.purpose}")
    return "\n".join(lines) if lines else "(no endpoints discovered)"


def _deduce_sequences(state: AgentState, llm) -> list[WorkflowSequence]:
    endpoints_str = _format_endpoints_for_prompt(state)
    base_url = _get_base_url(state)

    deduce_human = get_prompt("sequencing", "deduction", endpoints_str=endpoints_str)

    try:
        response = llm.invoke([
            SystemMessage(content=get_prompt("sequencing", "system")),
            HumanMessage(content=deduce_human),
        ])
        result = parse_sequencing(response.content).value
        log_llm_interaction(
            source="sequencing.deduce", system_prompt="You are a workflow analyst.",
            human_prompt=deduce_human, raw_response=response.content, parsed_ok=result is not None,
        )
        if result is None:
            return []
    except Exception as e:
        logger.exception("LLM structured output failed for workflow deduction")
        log_llm_interaction(
            source="sequencing.deduce", system_prompt="You are a workflow analyst.",
            human_prompt=deduce_human, raw_response="", parsed_ok=False, error=str(e),
        )
        return []

    sequences = []
    for seq in result.sequences:
        steps = [
            WorkflowStep(method=s.method, url=_resolve_url(s.url, base_url), purpose=s.purpose)
            for s in seq.steps
        ]
        sequences.append(WorkflowSequence(name=seq.name, reasoning=seq.reasoning, steps=steps))

    return sequences[:10]


def _sequences_display(sequences: list[WorkflowSequence]) -> str:
    lines = ["\n========== TOP 10 WORKFLOW SEQUENCES =========="]
    for i, seq in enumerate(sequences, 1):
        lines.append(f"\n--- Sequence #{i}: {seq.name} ---")
        lines.append(f"  Reasoning: {seq.reasoning}")
        for j, step in enumerate(seq.steps, 1):
            lines.append(f"  {j}. [{step.method}] {step.url}")
            if step.purpose:
                lines.append(f"     \u2192 {step.purpose}")
    lines.append("\n============================================\n")
    return "\n".join(lines)


async def _collect_steps_interactively(prompt_tool, base_url: str, instruction: str, prefill: list[WorkflowStep] | None = None) -> list[dict]:
    if prefill:
        lines_out = [f"  {j}. [{s.method}] {s.url}  \u2014  {s.purpose}" for j, s in enumerate(prefill, 1)]
        logger.info("Default steps:\n%s", "\n".join(lines_out))

    result_steps = []
    first = True
    while True:
        prompt_text = "Step {n} (METHOD /path - purpose, blank to finish): ".format(n=len(result_steps) + 1)
        if first:
            prompt_text = instruction + "\n" + prompt_text
            first = False
        line = (await prompt_tool.ainvoke({"prompt": prompt_text})).strip()
        if not line:
            break

        parts = line.split(None, 2)
        if len(parts) >= 2:
            method = parts[0].upper().rstrip(":")
            url = _resolve_url(parts[1], base_url)
            purpose = parts[2] if len(parts) > 2 else ""
            result_steps.append(WorkflowStep(method=method, url=url, purpose=purpose).model_dump())
        else:
            logger.info("Skipping unparseable step: %s", line)

    return result_steps


async def _get_user_choice(prompt_tool, sequences: list[WorkflowSequence], base_url: str) -> list[dict]:
    msg = _sequences_display(sequences)
    msg += """Choose an option:
  1-10  -  Pick a sequence or select multiple step as 1,2,4 or 1
  e     -  Edit sequence #1 (modify steps)
  c     -  Enter a completely custom sequence 
Your choice: """

    choice = (await prompt_tool.ainvoke({"prompt": msg})).strip().lower()

           
    if choice == "e":
        base = sequences[0] if sequences else None
        instruction = f"""Editing Sequence #1: {base.name if base else "Custom"}

Enter your desired steps, one per line, in the format:
METHOD /path - purpose

Example:
POST /identity/api/auth/register - Register new user
POST /identity/api/auth/login - Login
GET /identity/api/v2/user/dashboard - Get dashboard

"""
        return await _collect_steps_interactively(prompt_tool, base_url, instruction, base.steps if base else None)

    if choice == "c":
        instruction = """Enter your custom workflow sequence, one step per line:
METHOD /path - purpose

Example:
POST /identity/api/auth/login - Login
GET /identity/api/v2/user/dashboard - Get dashboard
POST /identity/api/vehicle/add - Add vehicle
"""
        return await _collect_steps_interactively(prompt_tool, base_url, instruction)

    # Multiple sequence selection feature    
    if choice:
        values = [value.strip() for value in choice.split(",")]

        if not all(value.isdigit() for value in values):
            raise ValueError(
                "Invalid selection. Enter sequence numbers such as 1 or 1,3,5."
            )

        indexes = []

        for value in values:
            index = int(value) - 1

            if not 0 <= index < len(sequences):
                raise ValueError(
                    f"Invalid sequence number: {value}. "
                    f"Choose between 1 and {len(sequences)}."
                )

            indexes.append(index)

        indexes = list(dict.fromkeys(indexes))

        selected_steps = []

        for index in indexes:
            selected_steps.extend(
                step.model_dump()  # json or dict data dump
                for step in sequences[index].steps
            )

        return selected_steps  # WorkFlowStep objects

    # If no valid choice was made, default to the first sequence
    if sequences:
        logger.info("Invalid choice, defaulting to ALL sequences (%d)", len(sequences))
        return [step.model_dump() for sequence in sequences for step in sequence.steps]

    return []

#---------------------------------------------------------------------------------------------------------------#

async def sequencing_node(
    state: AgentState,
    llm: Any | None = None,
    prompt_tool: Any | None = None,
    event_broadcaster: Any | None = None,
) -> dict:
    endpoints = state.get("discovered_endpoints", [])
    if not endpoints:
        logger.warning("No endpoints to sequence")
        return {"workflow_sequence": [], "status": "done"}

    llm = llm or load_llm("sequencing")
    prompt_tool = prompt_tool or create_prompt_user_tool()
    base_url = _get_base_url(state)

    logger.info("Deducing workflow sequences from %d endpoints", len(endpoints))
    sequences = _deduce_sequences(state, llm)

    if not sequences:
        logger.warning("LLM returned no sequences — setting empty workflow")
        return {"workflow_sequence": [], "status": "done"}

    logger.info("LLM deduced %d workflow sequences", len(sequences))

    steps = await _get_user_choice(prompt_tool, sequences, base_url)

    # Expose the sequence for external use

    log_workflow_sequence(steps)

    logger.info("Workflow sequence finalized with %d steps", len(steps))

    return {
        "workflow_sequence": steps,
        "status": "primary",
    }
