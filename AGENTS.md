# Application Testing Commands

- The PRIMARY test target for pipeline performance testing is **DVAPI** (a custom vulnerable API app, "au theme" login page, currently served at http://localhost:3000). This is NOT crAPI.

- crAPI (https://github.com/OWASP/crAPI) is a secondary/auxiliary test target — use it only for cross-validation scenarios.

- Check if the target app is already running.

  - DVAPI: web interface at http://localhost:3000 (login → `POST /api/login`, JWT cookie `auth=...`). Deploy/run instructions are in the DVAPI/ directory.

  - crAPI: web interface at port 8888.

- If the target is not running:

  - For crAPI, deploy it with:

    ```bash
    cd crAPI/deploy/docker
    docker compose up
    ```

  - Ask the user for permission when needed.

  - If deployment fails immediately, supply the command to the user and ask them to execute it.

# Iterative Improvment to SYSTEM PROMPTS
After each testing verrify from the user and suggest update to the system prompt.

PRIMARY_TESTING_AGENT_SYSTEM_PROMPT:
