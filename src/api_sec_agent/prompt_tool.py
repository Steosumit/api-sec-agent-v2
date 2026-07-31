import sys

from langchain_core.tools import StructuredTool


def create_prompt_user_tool() -> StructuredTool:
    async def prompt_user(prompt: str) -> str:
        print(f"\n=== AGENT ASKS ===", file=sys.stderr)
        print(f"{prompt}", file=sys.stderr)
        print(f"Your input: ", file=sys.stderr, end='', flush=True)
        response = sys.stdin.readline().strip()
        return response

    return StructuredTool.from_function(
        name="prompt_user",
        description="Ask the user a question and get their typed response. Use when you need credentials, registration details, or decisions.",
        coroutine=prompt_user,
    )
