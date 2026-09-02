"""Background HTTP server launcher — runs the FastAPI app on a daemon thread.

Used by CLI mode (`python main.py`) so external consumers (Final CRS adapter)
can pull verifier batches while the pipeline runs. The thread is daemonised
so the CLI process is free to exit when the pipeline finishes.
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any

logger = logging.getLogger(__name__)


def start_http_server_in_thread(
    host: str | None = None,
    port: int | None = None,
    *,
    app: Any | None = None,
) -> threading.Thread:
    """Launch the verifier-batches HTTP server in a daemon thread.

    Honours `API_SEC_AGENT_HTTP_HOST` / `API_SEC_AGENT_HTTP_PORT` env vars
    (defaults: `0.0.0.0` / `9001`). Returns the started `Thread`. The thread
    is a daemon, so the caller can shut the agent down without first
    stopping the server.
    """
    host = host or os.environ.get("API_SEC_AGENT_HTTP_HOST", "0.0.0.0")
    if port is None:
        try:
            port = int(os.environ.get("API_SEC_AGENT_HTTP_PORT", "9001"))
        except ValueError:
            port = 9001

    if app is None:
        from src.api_sec_agent.ui.server import app as default_app

        app = default_app

    import uvicorn

    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level=os.environ.get("API_SEC_AGENT_HTTP_LOG_LEVEL", "info"),
        access_log=False,
        lifespan="on",
    )
    server = uvicorn.Server(config)

    thread = threading.Thread(
        target=server.run,
        name="api-sec-agent-http",
        daemon=True,
    )
    thread.start()
    logger.info("Verifier HTTP server started on %s:%d (thread=%s)", host, port, thread.name)
    return thread