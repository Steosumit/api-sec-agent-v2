from decouple import config
import yaml
from langchain_openai import ChatOpenAI


# Lagacy code just keeping it
OMNIROUTE_BASE_URL = "http://localhost:20128/v1"
OMNIROUTE_MODEL = "qwen/qwen3-8b"
OMNIROUTE_API_KEY = config("OMNIROUTE_API_KEY")
# Lagacy code up

DISCOVERY_BASE_URL = "http://localhost:20128/v1"
DISCOVERY_MODEL = "nvidia/minimaxai/minimax-m3.1-flash"
DISCOVERY_API_KEY = config("DISCOVERY_API_KEY")

SEQUENCING_MODEL = "nvidia/minimaxai/minimax-m3.1-flash"
SEQUENCING_BASE_URL = "http://localhost:20128/v1"
SEQUENCING_API_KEY = config("SEQUENCING_API_KEY")

PRIMARY_TESTING_MODEL = "nvidia/minimaxai/minimax-m3.1-flash"
PRIMARY_TESTING_BASE_URL = "http://localhost:20128/v1"
PRIMARY_TESTING_API_KEY = config("PRIMARY_TESTING_API_KEY")

SECONDARY_TESTING_MODEL = "nvidia/minimaxai/minimax-m3.1-flash"
SECONDARY_TESTING_BASE_URL = "http://localhost:20128/v1"
SECONDARY_TESTING_API_KEY = config("SECONDARY_TESTING_API_KEY")


def load_llm(node_name: str) -> ChatOpenAI:
    print(f"Loading LLM for node: {node_name}")
    if node_name in ("discovery"):
        return ChatOpenAI(
            model=DISCOVERY_MODEL,
            base_url=DISCOVERY_BASE_URL,
            api_key=DISCOVERY_API_KEY,
            temperature=0.0,
        )
    if node_name in ("sequencing"):
            return ChatOpenAI(
                model=SEQUENCING_MODEL,
                base_url=SEQUENCING_BASE_URL,
                api_key=SEQUENCING_API_KEY,
                temperature=0.0,
            )
    elif node_name == "primary_testing":
            return ChatOpenAI(
                model=PRIMARY_TESTING_MODEL,
                base_url=PRIMARY_TESTING_BASE_URL,
                api_key=PRIMARY_TESTING_API_KEY,
                temperature=0.0,
                top_p=0.3,
            )
    elif node_name in ("secondary_testing", "verification"):
        return ChatOpenAI(
            model=SECONDARY_TESTING_MODEL,
            base_url=SECONDARY_TESTING_BASE_URL,
            api_key=SECONDARY_TESTING_API_KEY,
            temperature=0.0,
        )
    return ChatOpenAI(
        model=OMNIROUTE_MODEL,
        base_url=OMNIROUTE_BASE_URL,
        api_key=OMNIROUTE_API_KEY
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
