from decouple import config
from browser_use import ChatOllama
import yaml

def load_browser_use_llm():
    model = config("LLM_MODEL_NAME", default="gemma4:31b-cloud")
    host = config("LLM_API_BASE", default="http://localhost:11434")
    return ChatOllama(model=model, host=host)

def load_task_config(task_name: str, **kwargs) -> str:
    with open("config/tasks.yaml", "r") as f:
        tasks = yaml.safe_load(f)
    
    task = tasks[task_name]
    
    # Build prompt from workflow steps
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
