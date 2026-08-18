import uvicorn

from src.api_sec_agent.ui.server import app

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=9001, log_level="info")
