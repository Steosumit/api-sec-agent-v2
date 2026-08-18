# Application Testing Commands

- The PRIMARY test target for pipeline performance testing is **DVAPI** (a custom vulnerable API app, "au theme" login page, currently served at http://localhost:3000). This is NOT crAPI.

- crAPI (https://github.com/OWASP/crAPI) is a secondary/auxiliary test target — use it only for cross-validation scenarios.

- Check if the target app is already running.

  - DVAPI: web interface at http://localhost:3000 (login → `POST /api/login`, JWT cookie `auth=...`). Deploy/run instructions are in the DVAPI/ directory.

  - crAPI: web interface at port 8888.

- If the target is not running:

  - Ask the user for permission when needed.

  - If deployment fails immediately, supply the command to the user and ask them to execute it.

Whenever "Test" OR "End to End Testing" command is issued:

- Before starting any testing, do truncate the .jsonl files

- After test complition, check the jsonl telemetry files and analyse the result in shortest way detailed, highlighting what *worked good*, what *worked bad*.
