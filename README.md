# API Security Agent

> Autonomous, multi-agent API penetration testing pipeline — discover, sequence, probe, verify, and report OWASP API Top 10 vulnerabilities with a human-in-the-loop dashboard.

_Catch low hanging hard to find bugs and verify them with ease_

![Status](https://img.shields.io/badge/status-active--development-blue)
![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![LangGraph](https://img.shields.io/badge/orchestration-LangGraph-orange)
![MCP](https://img.shields.io/badge/tools-Model%20Context%20Protocol-purple)
![React](https://img.shields.io/badge/dashboard-React%2019-61DAFB?logo=react&logoColor=black)

---

## 1. Vision / Overview

**API Security Agent** is an autonomous, agentic system that automates end-to-end API security testing against *authorized* targets. Given a base URL, it crawls the application, infers stateful workflow sequences, executes baseline calls through a primary analyst, then re-probes every candidate finding with an isolated verifier agent to eliminate false positives — producing a final Markdown + HTML audit report mapped to the **OWASP API Security Top 10 (2023)**.

| Phase | Capability | Status |
|---|---|---|
| Discovery | ffuf fuzzing, browser crawling, OpenAPI ingest, nuclei scanning | ✅ Active |
| Sequencing | LLM-deduced workflow chains + HITL review gate | ✅ Active |
| Primary testing | Stateful execution + per-step LLM analysis | ✅ Active |
| Secondary testing | ReAct verifier (probe loop) for each candidate finding | ✅ Active |
| Reporting | Markdown + HTML report with CVSS & remediation | ✅ Active |
| Web dashboard | Live stepper, telemetry, HITL approvals, agent graph | ✅ Active |
| External integration | A2A support for other agents | 🔄 In progress |
| Multi-tenant identity | Per-tenant auth & rate limits in Docker mode | 📅 Planned |

---

## 2. Key Features / Capabilities

### Agents (LangGraph pipeline)

| Component | Role | Status |
|---|---|---|
| `discovery_node` | Multi-source endpoint discovery (ffuf, browser, OpenAPI, nuclei) | ✅ |
| `sequencing_node` | LLM-deduced top-10 vulnerability-targeting workflows | ✅ |
| `primary_testing_node` | Stateful execution + per-step security analysis | ✅ |
| `secondary_testing_node` | ReAct verifier with HTTP + auth header threading | ✅ |
| `reporting_node` | Markdown + HTML audit report generation | ✅ |
| Verifier subgraph | Isolated, evidence-grounded confirmation per finding | ✅ |

### Discovery sources

| Source | Role | Status |
|---|---|---|
| `ffuf` | Directory brute-forcing with configurable wordlist | ✅ |
| `@playwright/mcp` (browser) | ReAct agent crawling + network log harvesting | ✅ |
| OpenAPI spec ingest | Auto-probe `/openapi.json`, `/swagger.json`, etc. | ✅ |
| `nuclei` (optional) | Template-based scanning | ✅ |

### Dashboard / UI features

| Component | Role | Status |
|---|---|---|
| Vertical pipeline stepper | Real-time stage status (Discovery → Reporting) | ✅ |
| HITL approval panel | Review/edit deduced sequences before execution | ✅ |
| Live telemetry console | Discovery, LLM calls, tool calls, agent graph feeds | ✅ |
| Findings list | Severity-coded with verification status | ✅ |
| Report view | Rendered Markdown + download | ✅ |
| WebSocket prompt channel | Real-time human-in-the-loop prompts | ✅ |

### Integrations

| Component | Role | Status |
|---|---|---|
| External verifier batch API | Bearer-token-authed `/api/verifier/last_batch` endpoint | ✅ |
| Final CRS adapter callback | `API_SEC_ADAPTER_CALLBACK_URL` webhook | 🔄 |
| Skill-based reasoning | YAML/JSON skill matching (IDOR, SSRF, path traversal, business logic) | ✅ |
| JSONL telemetry | `llm_telemetry.jsonl`, `discovery_results.jsonl`, `verify_loop_telemetry.jsonl` | ✅ |

---

## 3. Architecture

The pipeline is a directed graph of specialized agents orchestrated by **LangGraph**, with a **FastAPI + WebSocket** backend serving a **React/Vite** dashboard.

```
                    ┌─────────────────────────────────────────────┐
                    │  CLI entry (main.py)  /  Web entry (main_web.py) │
                    └──────────────────┬──────────────────────────┘
                                       │
                          ┌────────────▼────────────┐
                          │     LangGraph State Machine      │
                          │      (src/api_sec_agent/graph.py) │
                          └────────────┬────────────┘
                                       │
            ┌──────────────────────────┼──────────────────────────┐
            ▼                          ▼                          ▼
   ┌─────────────────┐      ┌─────────────────┐      ┌─────────────────┐
   │   Discovery     │      │   Sequencing    │      │  Primary Testing │
   │ ── ffuf         │      │ ── LLM deduces  │      │ ── HTTP exec    │
   │ ── browser MCP  │─────▶│    top-10       │─────▶│ ── LLM step     │
   │ ── OpenAPI      │      │    workflows    │      │    analysis      │
   │ ── nuclei       │      │ ── HITL gate    │      │ ── Context mgr  │
   └─────────────────┘      └─────────────────┘      └────────┬────────┘
                                                               │
                                                    ┌──────────▼──────────┐
                                                    │  Secondary Testing  │
                                                    │  (per finding)      │
                                                    │ ── ReAct verifier   │
                                                    │ ── HTTP probe loop  │
                                                    │ ── Verdict:         │
                                                    │    confirmed|rejected│
                                                    │    |inconclusive    │
                                                    └──────────┬──────────┘
                                                               │
                                                    ┌──────────▼──────────┐
                                                    │      Reporting       │
                                                    │ ── Markdown + HTML  │
                                                    │ ── CVSS + remediation│
                                                    └─────────────────────┘
```

**Interaction summary:** The CLI/Web entry loads the LangGraph compiled graph and an `AgentState`. Each node mutates state and emits WebSocket events through an `EventBroadcaster` (NullBroadcaster in CLI mode, WebSocketBroadcaster in web mode). Discovery produces `discovered_endpoints`; sequencing produces `workflow_sequence`; primary testing threads auth state and produces `primary_findings`; secondary testing filters to `verified_findings`; reporting writes the final audit.

---

## 4. Technology Stack

### Backend / Orchestration

| Technology | Purpose |
|---|---|
| Python 3.12+ | Primary runtime |
| LangGraph | Stateful multi-agent orchestration (`StateGraph`, conditional edges) |
| LangChain Core | LLM tool/agent abstractions |
| Pydantic v2 | Strict typed models (EndpointInfo, PrimaryFinding, …) |
| FastAPI + Uvicorn | Web dashboard backend + WebSocket broadcaster |
| WebSockets | Live event streaming to dashboard |
| python-decouple | `.env` configuration loading |

### AI / ML

| Technology | Purpose |
|---|---|
| OmniRoute (OpenAI-compatible) | Default LLM gateway for all nodes (`oc/deepseek-v4-flash-free`) |
| NVIDIA NIM (optional) | Discovery & sequencing LLM via `langchain-nvidia-ai-endpoints` |
| Ollama (optional) | Local primary-testing LLM (e.g. `dolphin3-cyber`) |
| LangChain ReAct agents | Browser explorer, auth agent, verifier loop |
| Model Context Protocol (MCP) | Tool servers (browser, attack tools) |
| `browser-use` | Headless browser automation |

### Discovery / Security Tooling

| Technology | Purpose |
|---|---|
| `@playwright/mcp` | Stateful headless Chromium via MCP |
| `ffuf` | Directory/endpoint fuzzing |
| `nuclei` (optional) | Template-based vulnerability scanning |
| `httpx` (Python) | Async HTTP client for primary/secondary testing |

### Frontend / Dashboard

| Technology | Purpose |
|---|---|
| React 19 | UI framework |
| Vite 7 | Dev server + production bundler |
| Tailwind CSS 4 | Styling (matches `DESIGN.md` palette) |
| Lucide React | Iconography |
| WebSocket client | Live event subscription |

### Infra / Tooling

| Technology | Purpose |
|---|---|
| Docker + docker-compose | Containerized run (CLI or web mode) |
| `uv` | Python dependency management |
| pytest | Test suite |
| Ruff | Linting |

---

## 5. Quick Start

### Prerequisites

| Tool | Why | Install |
|---|---|---|
| **Python 3.12+** | Runtime | `sudo apt install python3 python3-pip` |
| **uv** | Python dependency manager | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| **Node.js 18+ & npm** | Runs the Playwright MCP browser server | `sudo apt install nodejs npm` |
| **ffuf** *(recommended)* | Directory/endpoint fuzzing | `sudo apt install ffuf` |
| **Ollama** *(optional)* | Local LLM for primary testing | `curl -fsSL https://ollama.com/install.sh \| sh` |
| **NVIDIA NIM API key** *(optional)* | Remote LLM for discovery & sequencing | Get from `https://build.nvidia.com` |

### Docker (recommended)

```bash
sudo docker compose build
sudo docker compose up             # CLI mode
MODE=web sudo docker compose up    # Web UI mode on :8080
```

### Local / manual

```bash
# 1. Clone & install
git clone <your-repo-url> && cd api-sec-agent
uv sync

# 2. Install Playwright Chromium
uv run playwright install chromium

# 3. Configure
cp .env.example .env
# Edit .env — see Configuration section below

# 4. Start a target app (intentionally vulnerable)
cd crAPI/deploy/docker
docker compose up                  # web UI: http://localhost:8888
cd -

# 5. Run the agent
uv run python main.py --url http://localhost:8888 \
    --username user@example.com --password password123
```

### Web dashboard

```bash
# Build the frontend once
cd src/api_sec_agent/ui/web
npm install && npm run build
cd -

# Serve API + dashboard
uv run python main_web.py          # open http://localhost:9001
```

For frontend development with hot reload:

```bash
cd src/api_sec_agent/ui/web && npm run dev   # open http://localhost:5173
```

### Access points after setup

| URL | Service |
|---|---|
| `http://localhost:9001` | Dashboard + API (local) |
| `http://localhost:8080` | Dashboard + API (Docker web mode) |
| `http://localhost:5173` | Vite dev server (frontend dev only) |
| `ws://localhost:9001/ws` | WebSocket event stream |
| `http://localhost:9001/api/verifier/last_batch` | Verifier batch API (bearer auth) |

---

## 6. Repository Structure

```
api-sec-agent/
├── main.py                       # CLI entry point
├── main_web.py                   # Web (FastAPI) entry point
├── entrypoint.sh                 # Docker entrypoint (CLI / web mode switch)
├── Dockerfile                    # Playwright + Node 22 + ffuf + nuclei image
├── docker-compose.yml            # Host-network container with SecLists mount
├── pyproject.toml                # Python dependencies (uv-managed)
├── uv.lock                       # Locked dependency graph
│
├── AGENTS.md                     # Internal testing commands & target rules
├── DESIGN.md                     # Dashboard design system (palette, layout)
│
├── src/api_sec_agent/
│   ├── graph.py                  # LangGraph StateGraph wiring
│   ├── state.py                  # AgentState TypedDict
│   ├── models.py                 # Pydantic v2 schemas (Endpoint, Finding, …)
│   ├── llm.py                    # LLM loader (OmniRoute / NIM / Ollama)
│   ├── llm_output.py             # Robust LLM JSON parser
│   ├── mcp_loader.py             # MCP server loader
│   ├── playwright_mcp.py         # Playwright MCP client wrapper
│   ├── prompt_tool.py            # Human-in-the-loop prompt tool
│   │
│   ├── nodes/                    # Pipeline stages
│   │   ├── discovery.py          # ffuf + browser + OpenAPI + nuclei
│   │   ├── sequencing.py         # LLM workflow deduction + HITL
│   │   ├── primary_testing.py    # Stateful execution + LLM analysis
│   │   ├── secondary_testing.py  # Per-finding verifier dispatch
│   │   ├── reporting.py          # Markdown + HTML audit reports
│   │   └── fuzzing.py            # ffuf + nuclei wrappers
│   │
│   ├── verifier/                 # ReAct verifier subgraph
│   │   ├── graph.py              # Verifier state graph
│   │   ├── run.py                # Per-candidate verifier entrypoint
│   │   ├── tools.py              # HTTP probe tools
│   │   ├── models.py             # Verifier-specific Pydantic models
│   │   ├── state.py              # Verifier state
│   │   └── batch_emit.py         # Batch emission for external API
│   │
│   ├── skills/                   # Skill-based reasoning (IDOR, SSRF, …)
│   │   ├── index.py              # Skill registry
│   │   ├── matcher.py            # Finding→skill matcher
│   │   └── yaml_formatter.py
│   │
│   ├── telemetry/                # JSONL event sinks
│   │   ├── llm_telemetry.jsonl
│   │   ├── discovery_results.jsonl
│   │   ├── verify_loop_telemetry.jsonl
│   │   └── skill_matches.jsonl
│   │
│   ├── ui/                       # FastAPI server + WebSocket broadcaster
│   │   ├── server.py             # REST + WebSocket routes
│   │   ├── events.py             # EventType enum + broadcasters
│   │   ├── prompt_channel.py     # WebSocket prompt channel
│   │   ├── telemetry_api.py      # Telemetry read API
│   │   ├── thread_server.py      # Background HTTP server helper
│   │   └── web/                  # React + Vite dashboard frontend
│   │       ├── src/
│   │       │   ├── App.jsx
│   │       │   ├── store.js
│   │       │   ├── config.js
│   │       │   └── components/   # PipelineStepper, HitlPanel, feeds/…
│   │       ├── package.json
│   │       └── vite.config.js
│   │
│   └── browser/
│
├── config/                       # Agent & task YAML configs
│   ├── agents.yaml
│   ├── tasks.yaml
│   ├── mcp_servers.json
│   └── discovery_agent_mcp_servers.json
│
├── skills/                       # Skill markdown sources
│   ├── idor.md                   # IDOR / BOLA
│   ├── ssrf.md                   # Server-Side Request Forgery
│   ├── path_traversal.md         # Path traversal
│   └── business_logic.md
│
├── tests/                        # pytest suite
│   ├── test_discovery.py
│   ├── test_llm_output.py
│   ├── test_verifier.py
│   ├── test_batch_emit.py
│   └── test_skills.py
│
├── docs/                         # Reference diagrams & notes
│   ├── architecture.png
│   ├── pipeline_workflow.drawio
│   ├── primary_testing_workflow.excalidraw
│   ├── verifier_workflow.drawio
│   ├── ideation.md
│   ├── learning.md
│   ├── Research.md
│   └── Task.md
│
├── data/                         # Runtime JSONL output (mounted in Docker)
├── run_verifier_scenario.py      # Standalone verifier scenario runner
└── .env.example                  # Environment variable template
```

---

## 7. Configuration

The agent reads configuration from environment variables (via `python-decouple`). A template lives at `.env.example`.

| Variable | Purpose | Default |
|---|---|---|
| `OMNIROUTE_BASE_URL` | OpenAI-compatible LLM gateway | `http://localhost:20128/v1` |
| `OMNIROUTE_MODEL` | Model name passed to the gateway | `oc/deepseek-v4-flash-free` |
| `OMNIROUTE_API_KEY` | API key for the gateway | (dev default in `llm.py`) |
| `NIM_API_KEY` | NVIDIA NIM API key (alternative LLM) | — |
| `OLLAMA_BASE_URL` | Local Ollama endpoint | `http://localhost:11434` |
| `OLLAMA_MODEL` | Local model for primary testing | `dolphin3-cyber` |
| `WORDLIST_PATH` | ffuf wordlist | `/usr/share/SecLists/Discovery/Web-Content/common.txt` |
| `NUCLEI_TEMPLATES` | Optional nuclei template path | — |
| `OPENAPI_SPEC` | URL or local path to an OpenAPI spec | — (auto-probe) |
| `MODE` | `cli` or `web` (Docker entrypoint switch) | `cli` |
| `TARGET_URL` | Default target when running via Docker | `http://localhost:8888` |
| `API_SEC_AGENT_API_TOKEN` | Bearer token for `/api/verifier/last_batch` | — (open in dev) |
| `API_SEC_ADAPTER_CALLBACK_URL` | Final CRS adapter webhook | — |
| `API_SEC_AGENT_HTTP_HOST` | HTTP server bind host | `0.0.0.0` |
| `API_SEC_AGENT_HTTP_PORT` | HTTP server bind port | `9001` |
| `LLM_TELEMETRY_PATH` | LLM interaction JSONL sink | `/app/data/llm_telemetry.jsonl` |
| `DISCOVERY_RESULTS_PATH` | Discovery results JSONL sink | `/app/data/discovery_results.jsonl` |
| `API_SEC_VERIFIER_BATCHES_PATH` | Verifier batch output dir | `/app/data/verifier_batches` |

### External API auth

The verifier batch endpoint (`GET /api/verifier/last_batch`) accepts a bearer token. When `API_SEC_AGENT_API_TOKEN` is unset, the endpoint is open (dev mode). When set, requests must include `Authorization: Bearer <token>`.

---

## 8. Usage / Examples

### CLI — run the full pipeline

```bash
uv run python main.py --url http://localhost:8888 \
    --username user@example.com --password password123
```

Sample console output:

```
Starting API Security Agent on: http://localhost:8888

--- Pipeline Complete ---
Discovered 27 endpoints
  GET /identity/api/v2/user/dashboard - Profile dashboard
  POST /identity/api/auth/login - Authenticate user
  ...

--- Approved Workflow (4 steps) ---
  1. [POST] http://localhost:8888/identity/api/auth/login → 200  —  Login
  2. [GET]  http://localhost:8888/identity/api/v2/user/dashboard → 200  —  Load profile
  ...

--- Primary Analysis Findings (3) ---
  [HIGH] broken_object_level_authorization
    User A can read User B's profile by ID
    OWASP: API1:2023 - Broken Object Level Authorization

--- Verified Findings (2) ---
  [CONFIRMED] broken_object_level_authorization  (confidence 0.85)
    http://localhost:8888/identity/api/v2/user/dashboard
    Re-probe with user B's ID returned 200 + sensitive fields

--- Markdown report ready (2 confirmed) ---
# API Security Audit Report
...
```

### Web dashboard

```bash
uv run python main_web.py
# open http://localhost:9001
```

The dashboard shows:
- A **vertical pipeline stepper** on the left (Discovery → Sequencing → Primary → Secondary → Reporting)
- A **HITL approval panel** (blue) when the sequencing node needs a human to pick/edit workflows
- A **tabbed telemetry console** for Discovery, LLM calls, Tool calls, and the Agent graph
- A **findings list** with severity, OWASP category, and verification status
- A **report view** that renders the final Markdown audit

### Verifier batch API

```bash
curl -H "Authorization: Bearer $API_SEC_AGENT_API_TOKEN" \
     "http://localhost:9001/api/verifier/last_batch"
```

Returns the most recent verifier batch(es) for downstream consumption by the Final CRS adapter.

### Running tests

```bash
.venv/bin/python -m pytest
```

---

## 9. Security Principles / Considerations

| Principle | How it is enforced |
|---|---|
| **Authorized use only** | README, license, and tool disclaimers explicitly require written authorization before testing any target. |
| **Least privilege** | Docker container requests only `NET_RAW`, `NET_ADMIN`, `SYS_ADMIN`, `SYS_PTRACE` caps needed for `ffuf`/`nuclei`/browser; mount of `SecLists` is read-only. |
| **Auditability** | Every LLM call, every tool call, every discovery result, and every verifier probe is appended to a JSONL sink under `data/` (or `/app/data/` in Docker). |
| **Verification over trust** | Primary findings are *candidates*. The verifier subgraph re-probes each one with explicit HTTP tools and an isolated context — only `confirmed` verdicts reach the report. |
| **Conservative primary testing** | The primary analyst prompt explicitly enumerates what is **not** a vulnerability (401/403 without creds, 4xx validation errors, 404s, rate limits) and is biased toward fewer, higher-confidence findings. |
| **Skill-bound reasoning** | Verifier reasoning is grounded in YAML/JSON skills (`idor`, `ssrf`, `path_traversal`, `business_logic`) rather than free-form LLM intuition. |
| **HITL for destructive or high-risk flows** | Sequence approval is gated by a human checkpoint before execution. The dashboard surfaces this as a blocking blue callout, not just a status dot. |
| **No raw credential exposure** | Auth agent prompts explicitly forbid printing raw credentials or full tokens; session cookies are extracted deterministically from the browser context. |
| **Bearer auth on integration endpoints** | External verifier batch API requires `Authorization: Bearer <token>` when `API_SEC_AGENT_API_TOKEN` is set. |
| **Structured outputs** | All inter-agent data crosses typed Pydantic models — no unvalidated dicts flow into verification or reporting. |

---

## 10. Roadmap

| Phase | Item | Status |
|---|---|---|
| 1 | ffuf + browser + OpenAPI + nuclei discovery | ✅ |
| 1 | LLM-deduced workflow sequencing + HITL | ✅ |
| 1 | Primary testing with per-step LLM analysis | ✅ |
| 1 | ReAct verifier (tool loop) for each candidate | ✅ |
| 1 | Markdown + HTML report with CVSS & remediation | ✅ |
| 2 | React/Vite dashboard with live telemetry | ✅ |
| 2 | WebSocket prompt channel for HITL | ✅ |
| 2 | External verifier batch API | ✅ |
| 2 | JSONL telemetry across all nodes | ✅ |
| 2 | Skill-based reasoning (IDOR/SSRF/PT/BL) | ✅ |
| 3 | A2A support for other agents | 🔄 |
| 3 | Multi-tenant identity & per-tenant rate limits | 📅 |
| 3 | Persistent workflow/run history & diffing | 📅 |
| 3 | Pluggable auth strategies (OAuth2, API key, mTLS) | 📅 |
| 3 | Distributed worker pool for long pipelines | 📅 |

---

## 11. Contributing

1. **Fork** the repository and create a topic branch: `git checkout -b feat/your-feature`
2. **Install** dependencies: `uv sync` and `cd src/api_sec_agent/ui/web && npm install`
3. **Run tests**: `.venv/bin/python -m pytest`
4. **Lint**: `ruff check src tests` (matches `.ruff_cache` usage)
5. **Open a Pull Request** with a clear description and link any related issue.

### Priority areas needing help

- **New skills** — add `skills/<class>.md` with triggers (finding types, URL patterns, OWASP category) and `match_for_finding_detailed` will pick it up automatically.
- **New verifier tools** — extend `src/api_sec_agent/verifier/tools.py` to give the verifier richer probe primitives.
- **Discovery adapters** — add a new phase inside `nodes/discovery.py` for new endpoint-discovery sources.
- **Frontend feeds** — add a new component under `src/api_sec_agent/ui/web/src/components/feeds/` for a new telemetry view.
- **OWASP API Top 10 coverage** — improve prompt or model selection for categories with low recall.

### Commit style

Short imperative subject (≤72 chars) — e.g. `verifier: clamp turn budget when auth is missing`.

---

## 12. Disclaimer / Legal

> **⚠️ This tool is intended ONLY for testing systems you own or have explicit written authorization to test.** Unauthorized use of this software against systems you do not own or have permission to test is **illegal** and unethical.

By using this software you agree that:

- You will only run it against **targets you are authorized to test** (your own applications, sanctioned bug-bounty targets, or lab apps like `crAPI` / `DVAPI` / `VAmPI` / `JuiceShop`).
- The authors and contributors **accept no liability** for damages caused by misuse of this tool.
- The tool is provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement.
- You are solely responsible for ensuring your use complies with all applicable local, state, national, and international laws.

**Recommended lab targets** for safe practice:

| Target | URL | Notes |
|---|---|---|
| `crAPI` (OWASP) | http://localhost:8888 | Secondary test target — for cross-validation. |
| `DVAPI` | http://localhost:3000 | Primary test target (custom "au theme" login page). |
| `VAmPI` | http://localhost:5000 | Vulnerable API. |
| `JuiceShop` (OWASP) | http://localhost:3000 | Web app, not strictly API-only. |

---

## 13. License

This project is released under the **MIT License**. See [`LICENSE`](./LICENSE) for the full text.

---

## 14. Acknowledgments

- **OWASP API Security Top 10 (2023)** — categorization and remediation guidance.
- **LangGraph / LangChain** — agent orchestration and tool abstractions.
- **Model Context Protocol (MCP)** — tool server protocol used by the browser and verifier agents.
- **Playwright** — headless browser automation.
- **ffuf / nuclei** — endpoint discovery and template scanning.
- **crAPI / DVAPI / VAmPI / JuiceShop** — safe lab targets for testing and demonstration.

---

## 15. Footer

| Resource | Link |
|---|---|
| Source | this repository |
| Issues | this repository's issue tracker |
| Architecture diagrams | `docs/architecture.png`, `docs/pipeline_workflow.drawio`, `docs/verifier_workflow.drawio` |
| Design system | [`DESIGN.md`](./DESIGN.md) |
| Project notes | [`docs/ideation.md`](./docs/ideation.md), [`docs/learning.md`](./docs/learning.md) |
| Internal testing rules | [`AGENTS.md`](./AGENTS.md) |
| License | [`LICENSE`](./LICENSE) |

> Built for offensive security research, defensive validation, and CTF/lab use. Test responsibly.
