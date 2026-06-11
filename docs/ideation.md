# 1. Overview
A multi-agent, autonomous system designed to automate API security testing. The system intelligently handles endpoint discovery, stateful workflow sequencing, deep-reasoning vulnerability analysis, and standardized report generation.
# 2. Functional Requirements
## 2.1 API Discovery & Enumeration
Given a target base URL, the system must automatically discover potential API endpoints using hybrid techniques:
- Active Fuzzing: Utilize directory brute-forcing tools (e.g., ffuf with standard wordlists like dirb/big.txt) to map out hidden endpoints.
- Browser-Based Crawling Agent: Spin up a headless sandbox browser to visit known endpoints, parse HTML/DOM elements, and passively extract additional API routes invoked by the frontend using a Agent with browser MCP tools
## 2.2 Intelligent Workflow Sequencing
Instead of blindly testing endpoints in isolation, the system must understand the logical flow of the application:
- Sequence Deduction: Analyze the discovered endpoints to infer stateful sequences (e.g., Register [POST] → Login [POST] → Create Entry [POST]).
- User Verification: Present the Top 3 most probable workflow sequences to the user.
- Human-in-the-Loop (HITL): Accept manual edits, additions, or re-ordering of the workflow sequence from the user before initiating the test suite.
## 2.3 Dynamic Context Management
- State Tracking: Monitor the Request/Response lifecycle across sequenced API calls.
- Context Summarization: After each cycle, automatically generate a concise LLM-driven summary of the application's behavior, state changes (e.g., auth tokens received), and data models to maintain context for subsequent agentic actions.
## 2.4 Baseline API Analysis (Primary Testing)
- Execution: Iterate through the approved API workflows in their expected sequence.
- LLM Evaluation: Pass the raw requests, responses, and rolling context to an LLM for initial analysis.
- Structured Output: Enforce strict data extraction by requiring the LLM to return insights parsed into predefined Pydantic models.
## 2.5 Deep Vulnerability Probing (Secondary Agentic Testing)
- Advanced Reasoning: Forward the structured outputs and insights from the Primary Testing phase to a secondary autonomous agent.
- Tool Access via MCP: Equip this agent with Model Context Protocol (MCP) servers, granting it access to specialized security tools, databases, or script execution environments.
- Autonomous Exploitation: Allow the agent to use its reasoning capabilities to actively probe for complex logic flaws, authorization bypasses, and chained vulnerabilities based on the primary findings.
## 2.6 Agent Orchestration (CrewAI)
- Declarative Configuration: Define the roles, goals, backstories, and task delegations of all agents (Discovery, Primary Analyst, Secondary Attacker, Reporter) centrally using YAML configuration files for easy tuning and scalability.
# 3. Non-Functional Requirements
- Security Standards Compliance: All testing methodologies and final reports must explicitly assess and reference the OWASP API Security Top 10 vulnerabilities.
- Standardized Reporting: The final output must follow an industry-standard security report format (Executive Summary, Vulnerability Details, CVSS scores, Proof of Concept, and Remediation advice).
- Extensibility: The system architecture must decouple the CLI/agentic backend from the presentation layer to support an easy-to-navigate graphical User Interface (UI) in later releases.