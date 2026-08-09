from decouple import config
import yaml
from langchain_openai import ChatOpenAI


OMNIROUTE_BASE_URL = "http://localhost:20128/v1"
OMNIROUTE_MODEL = "oc/deepseek-v4-flash-free"
OMNIROUTE_API_KEY = "sk-94caab48323cfadb-7cfe24-4e14330d"


def load_llm(node_name: str) -> ChatOpenAI:
    if node_name in ("discovery", "sequencing"):
        return ChatOpenAI(
            model=config("OMNIROUTE_MODEL", default=OMNIROUTE_MODEL),
            base_url=config("OMNIROUTE_BASE_URL", default=OMNIROUTE_BASE_URL),
            api_key=config("OMNIROUTE_API_KEY", default=OMNIROUTE_API_KEY),
            temperature=0.0,
        )
    elif node_name in ("secondary_testing", "verification"):
        return ChatOpenAI(
            model=config("OMNIROUTE_MODEL", default=OMNIROUTE_MODEL),
            base_url=config("OMNIROUTE_BASE_URL", default=OMNIROUTE_BASE_URL),
            api_key=config("OMNIROUTE_API_KEY", default=OMNIROUTE_API_KEY),
            temperature=0.0,
        )
    elif node_name == "primary_testing":
        return ChatOpenAI(
            model=config("OMNIROUTE_MODEL", default=OMNIROUTE_MODEL),
            base_url=config("OMNIROUTE_BASE_URL", default=OMNIROUTE_BASE_URL),
            api_key=config("OMNIROUTE_API_KEY", default=OMNIROUTE_API_KEY),
            temperature=0.0,
            top_p=0.3,
        )
    return ChatOpenAI(
        model=config("OMNIROUTE_MODEL", default=OMNIROUTE_MODEL),
        base_url=config("OMNIROUTE_BASE_URL", default=OMNIROUTE_BASE_URL),
        api_key=config("OMNIROUTE_API_KEY", default=OMNIROUTE_API_KEY),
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
