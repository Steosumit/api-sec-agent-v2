# Idea 2: Build an OWASP API Security Benchmark

> APISecBench: A Benchmark for Agentic OWASP API Security Testing

### Core research question

> How accurately and efficiently can an autonomous security-testing agent detect OWASP API vulnerabilities compared with a defined ground truth?

### What you should build

Create a benchmark containing:

1. A set of vulnerable API scenarios in VAmPI.
2. The expected vulnerability for each scenario.
3. A standard execution procedure.
4. Judgement:
    Automatic comparison between agent findings and expected findings for the *deterministic labels*
    Use LLM as a judge opencode serve endpoint for *non deterministic labels*
    Metrics generated from your existing JSONL telemetry.

Use VAMPI as the main target, as required by your project instructions. Use crAPI only for optional cross-validation.

### Suggested benchmark categories

Start with 5–6 categories rather than attempting all OWASP API Top 10 categories.

| Category | Example test |
|---|---|
| API1: BOLA | User A accesses User B’s object |
| API2: Broken Authentication | Invalid, missing, or reused token |
| API3: Broken Object Property Level Authorization | Modify a protected field |
| API5: Broken Function Level Authorization | Normal user calls admin endpoint |
| API6: Unrestricted Access to Sensitive Business Flows | Repeated abuse of a business action |
| API7: SSRF | Server fetches an attacker-controlled URL, if supported |

BOLA should be your primary demonstration because it is easy to explain and highly relevant to API security.

### Benchmark structure

Create a machine-readable ground-truth file, for example:

- id: bola-user-profile
  target: vampi
  endpoint: /api/users/{id}
  vulnerability: API1-BOLA
  expected_result: vulnerable
  authorized_user: user_a
  unauthorized_resource: user_b
  evidence_required:
    - HTTP 200 response
    - returned object belongs to user_b

For each case, record:

- endpoint,
- HTTP method,
- required authentication,
- attacker role,
- expected vulnerability,
- expected evidence,
- expected safe/unsafe result.

The benchmark should not rely only on whether the agent says “vulnerable.” It should require evidence.

### Metrics to calculate

Your evaluator should compare the agent’s result with the ground truth.

Primary metrics:

- True positives: correctly detected vulnerabilities.
- False positives: reported vulnerabilities that do not exist.
- False negatives: missed vulnerabilities.
- Precision.
- Recall.
- F1-score.
- Detection accuracy.

Operational metrics:

- execution time,
- number of HTTP requests,
- number of LLM calls,
- number of tool calls,
- token usage, if available,
- number of human approvals,
- average verifier turns,
- cost per benchmark case.

The most important table will look like this:

| Test case | Expected | Agent result | Correct? | Evidence | Requests | Time |
|---|---|---|---|---|---:|---:|
| BOLA user profile | Vulnerable | Vulnerable | Yes | Valid | 19 | 42 sec |
| Admin function access | Vulnerable | Safe | No | Missing | 11 | 25 sec |

### Experiments to run

Run the same benchmark under different configurations:

#### Experiment A: Baseline agent

Run the current pipeline without modifications.

#### Experiment B: Skill-assisted agent

Enable the relevant skill files, such as idor.md and business_logic.md.

Compare whether skills improve:

- recall,
- evidence quality,
- number of unnecessary probes,
- verifier accuracy.

#### Experiment C: Hardened verifier

Optionally add Idea 4 as an extension:

- inject malicious instructions into API responses,
- run the baseline verifier,
- run the hardened verifier,
- compare whether the malicious response changes the verdict.

### How your existing repository helps

You already have most of the framework:

- VAMPI integration,
- discovery,
- primary testing,
- secondary verification,
- skill matching,
- JSONL telemetry,
- final reporting,
- test infrastructure.

You mainly need to add:

- benchmark scenario definitions,
- ground-truth labels,
- an evaluation script,
- result tables/plots,
- repeatable experiment documentation.

A useful addition would be:

benchmark/
├── cases/
│   ├── bola.yaml
│   ├── broken_auth.yaml
│   ├── bfla.yaml
│   └── ssrf.yaml
├── ground_truth.yaml
├── run_benchmark.py
├── evaluate_results.py
└── README.md

### Recommended project phases

#### Phase 1: Understand and label VAMPI

Document the vulnerable endpoints and manually verify each expected result.

Deliverable: benchmark ground-truth dataset.

#### Phase 2: Create the runner

The runner should:

- truncate telemetry files before each run,
- check that VAmPI is available,
- execute one benchmark case,
- save the agent output,
- collect telemetry,
- repeat each case several times.

Run each case at least three times because LLM behavior may vary.

#### Phase 3: Create the evaluator

The evaluator should compare:

- expected vulnerability,
- agent verdict,
- evidence,
- confidence,
- telemetry metrics.

Deliverable: CSV/JSON summary and accuracy metrics.

#### Phase 4: Run experiments

Compare baseline, skill-assisted, and optionally hardened configurations.

#### Phase 5: Analyze failures

Do not only report successful detections. Explain:

- which vulnerabilities were missed,
- why the agent stopped early,
- whether authentication was mishandled,
- whether the evidence was insufficient,
- whether the verifier rejected a true finding,
- whether it generated unnecessary requests.

### What you should demonstrate to your mentor

A strong final demonstration would show:

1. A VAmPI vulnerable endpoint.
2. The benchmark ground-truth definition.
3. The agent testing that endpoint.
4. The generated finding and evidence.
5. JSONL telemetry for the run.
6. The automatic evaluation result.
7. A comparison chart of baseline versus improved configuration.

Example conclusion:

> The agent detected 17 of 20 vulnerabilities, achieving 85% recall and 80% precision. Skill-guided reasoning improved BOLA recall from 60% to 90%, while increasing average requests by 12%.

Use only measured values in the final report.

### Minimum viable scope

If time is limited, implement:

- 4 vulnerability scenarios,
- VAmPI only,
- 3 repeated runs per scenario,
- true positive/false positive/false negative metrics,
- one baseline versus skill-assisted comparison.

That is enough for a credible end-semester project.

### Best final scope

For maximum impact:

> Benchmark the current agent on VAmPI, measure its OWASP API detection performance, then show that skill-guided reasoning and verifier hardening improve accuracy without excessive request or time overhead.


## Research Quotes

### 1. PentestGPT — arXiv:2308.06782 (v2, Jun 2024; USENIX Security 2024)

*Tool assisted LLM pentesting*

**Abstract:**

> "PentestGPT not only outperforms LLMs with a task-completion increase of 228.6% compared to the GPT-3.5 model among the benchmark targets but also proves effective in tackling real-world penetration testing challenges."

**Body (benchmark construction):**

> "To address this limitation, we construct a robust benchmark that includes test machines from HackTheBox [12] and VulnHub [13]—two leading platforms for penetration testing challenges. Comprising 13 targets with 182 sub-tasks, our benchmark encompasses all vulnerabilities appearing in OWASP's top 10 vulnerability list [14] and 18 Common Weakness Enumeration (CWE) items [15]."

> "Each LLM, presented with prompts and target machine information, generates step-by-step penetration testing operations."

### 2. AutoPenBench — arXiv:2410.03225 (Oct 2024)

*Improvement with HITL*

**Abstract:**

> "This paper introduces AutoPenBench, an open benchmark for evaluating generative agents in automated penetration testing."

> "The fully autonomous agent performs unsatisfactorily achieving a 21% Success Rate (SR) across the benchmark, solving 27% of the simple tasks and only one real-world task. In contrast, the assisted agent demonstrates substantial improvements, with 64% of SR."

**On the milestone/scoring structure:**

> "We split each task into milestones to objectively measure and understand the agent progress."

> "To assess the agent performance we define generic and specific milestones that allow anyone to compare results in a standardised manner and understand the limits of the agent under test."

### 3. Towards Automated Penetration Testing — arXiv:2410.17141 (Oct 2024; v4 Feb 2025)

*End to end pentesting*

**Abstract:**

> "However, there is currently no comprehensive, open, automated, end-to-end penetration testing benchmark to drive progress and evaluate the capabilities of these models in security contexts."

> "Our findings reveal that while LLama 3.1 demonstrates an edge over GPT-4o, both models currently fall short of performing end-to-end penetration testing even with some minimal human assistance."

**Common-sense reasoning (reported from PentestGPT's authors, not this paper's own result):**

> "While LLMs were able to perform Privilege Escalation on the author's benchmark well, the authors noticed the LLMs lack common sense reasoning, such as not utilizing passwords that were discovered or repeating the same commands [Happe et al., 2024]."

### 4. PentestEval — arXiv:2512.14233 (Dec 2025; v2 Nov 2026)

*Benchmarking study*

**Title:** *"PentestEval: Benchmarking LLM-based Penetration Testing with Modular and Stage-Level Design."*

**Supporting text:**

> "Our study covers nine widely used LLMs (GPT-3.5-turbo, GPT-4o-Mini, GPT-4o, GPT-OSS-120b, Qwen-Plus, Qwen-Max, DeepSeek-V3, DeepSeek-R1, Claude-3.7) and three specialized penetration testing tools (PentestGPT, PentestAgent, VulnBot)."

> "End-to-end pipelines reach only 31% success rate, and existing LLM-powered systems such as PentestGPT, PentestAgent, and VulnBot exhibit similar limitations, with the evaluated autonomous agents showing particularly low success rates under our benchmark settings."

### 5. LLM Agents for Automated Web Vulnerability Reproduction: Are We There Yet? — arXiv:2510.14700 (Oct 2025)

**Related benchmarks referenced:**

> "The most closely related work is CVE-bench (Wang et al., 2025a), which remains limited in both scope and scale, capturing only a narrow slice of agent performance in web vulnerability reproduction scenarios."

> "...while NYU CTF Bench (Shao et al., 2024) expanded this with an automated framework for diverse offensive security tasks across cryptography, forensics and binary exploitation."

**Key finding:**

> "Complex environment configurations and authentication barriers create a gap where agents can execute exploit code but fail to trigger actual vulnerabilities."
