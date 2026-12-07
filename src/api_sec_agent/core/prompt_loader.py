from functools import lru_cache
from pathlib import Path
import yaml

# Vars
_PROMPTS_FILE = Path(__file__).resolve().parents[3] / "config" / "prompts.yaml"

# Helper function
@lru_cache(maxsize=1)
def _load_prompts() -> dict:
    with _PROMPTS_FILE.open(encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def get_prompt(agent: str, name: str, **variables) -> str:
    """Takes agent and prompt name to find the prompt.
    Put variables in the prompt using format dynamically."""

    try:
        agent_prompts = _load_prompts()[agent]
        prompt = agent_prompts[name]
    except KeyError:
        raise KeyError(f"Prompt not found: agent={agent!r}, name={name!r}")

    if not isinstance(prompt, str):
        raise TypeError(f"Prompt must be a string: agent={agent!r}, name={name!r}")

    return prompt.format(**variables)