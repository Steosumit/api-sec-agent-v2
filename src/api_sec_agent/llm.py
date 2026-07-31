from decouple import config
import yaml
from langchain_nvidia_ai_endpoints import ChatNVIDIA


def load_llm() -> ChatNVIDIA:
    return ChatNVIDIA(
        model="mistralai/mistral-nemotron",
        api_key=config("NIM_API_KEY"),
    )


def load_task_config(task_name: str, **kwargs) -> str:
    with open("config/tasks.yaml", "r") as f:
        tasks = yaml.safe_load(f)

    task = tasks[task_name]

    workflow = "\n".join(
        f"Step {s['step']} — {s['action']}:\n{s['instruction']}"
        for s in task["workflow"]
    )

    rules = "\n".join(f"- {r}" for r in task["rules"])

    prompt = f"""{task['description']}

Workflow:
{workflow}

CRITICAL RULES:
{rules}

Expected Output: {task['expected_output']}"""

    return prompt.format(**kwargs)
