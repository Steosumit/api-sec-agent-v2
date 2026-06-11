import sys
from crewai.tools import BaseTool
from pydantic import BaseModel, Field
from typing import Type

class PromptUserInput(BaseModel):
    prompt: str = Field(..., description="The question to display to the user")

class PromptUserTool(BaseTool):
    name: str = "prompt_user"
    description: str = "Ask the user a question and get their typed response. Use this when you need credentials, registration details, or decisions from the user."
    args_schema: Type[BaseModel] = PromptUserInput

    def _run(self, prompt: str) -> str:
        print(f"\n=== AGENT ASKS ===", file=sys.stderr)
        print(f"{prompt}", file=sys.stderr)
        print(f"Your input: ", file=sys.stderr, end='', flush=True)
        response = sys.stdin.readline().strip()
        return response
