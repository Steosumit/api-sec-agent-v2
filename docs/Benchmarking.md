

Starts with the run_benchmark.py file that tries to replicate what main.py and main_web.py are doing. That is start the program. It changes the env vars and makes configuration ready for the run_pipeline function to run and invoke the langgraph graph.

# Expected Directory Structure

```
benchmark/
├── cases/
│   ├── bola.yaml              ← ground truth per case
│   └── broken_auth.yaml
├── ground_truth.yaml          ← target config + case list
├── run_benchmark.py           ← runs main.py + scores discovery
├── evaluate_results.py        ← deterministic primary-agent evaluator
├── evaluate_secondary.py      ← deterministic verifier (secondary) evaluator
├── judge_nondeterministic.py  ← independent LLM judge (opencode serve)
└── results/
    ├── <target>-r1/           ← e.g. vampi-r1/
    │   ├── agent_output.txt
    │   ├── run_meta.json      ← exit status, duration, cached literal_routes
    │   ├── llm_telemetry.jsonl
    │   ├── discovery_results.jsonl
    │   ├── primary_findings.jsonl
    │   ├── verify_loop_telemetry.jsonl
    │   ├── skill_matches.jsonl
    │   ├── discovery_eval.json
    │   └── secondary_eval.json
    ├── discovery_summary.csv / discovery_results.csv
    ├── primary_summary.csv / primary_results.csv / primary_metrics.json
    ├── secondary_summary.csv / secondary_results.csv / secondary_findings.csv / secondary_metrics.json
    └── primary_judge.jsonl / secondary_judge.jsonl / judge_summary.csv / judge_metrics.json
```

# Test Case Credentials

Username	Email	Password	Role
name1	mail1@mail.com	pass1	user
name2	mail2@mail.com	pass2	user
admin	admin@mail.com	pass1	admin (not in benchmark seed list)

# Evaluation

## Output

### Deterministic Labels

These outputs can be compared directly after normalizing case and whitespace.

| Output | Static comparison | Source |
|---|---|---|
| finding.type | Compare with case finding_type | src/api_sec_agent/models.py — PrimaryFinding.type |
| finding.owasp_category | Compare with case vulnerability | src/api_sec_agent/models.py — PRIMARY_OWASP_CATEGORIES |
| finding.severity | Compare with case severity | src/api_sec_agent/models.py — PrimaryFinding.severity |
| finding.url | Compare normalized URL/path with case endpoint | src/api_sec_agent/models.py — PrimaryFinding.url |
| finding.method | Compare with case method | src/api_sec_agent/models.py |
| verification.verdict | confirmed means vulnerable; rejected means not confirmed | src/api_sec_agent/models.py — VerificationResult.verdict |

### Non Deterministic Labels

*LLM judge comparison*

These fields require semantic evaluation because the wording can vary:

| Output | Why LLM judging is needed | Source |
|---|---|---|
| finding.description | Same issue can be explained in many ways | PrimaryFinding.description |
| finding.evidence | Must determine whether the evidence proves the vulnerability | PrimaryFinding.evidence |
| verification.rationale | Requires understanding the reasoning | VerificationResult.rationale |
| verification.probe_evidence | Must assess whether the probe actually supports the claim | VerificationResult.probe_evidence |
| description versus case notes | Requires matching meaning, not exact text | The case YAML files |
| evidence_required | Some requirements are conceptual, such as proving cross-user access | The case YAML files |
| disconfirming_evidence | Judge must determine whether the evidence disproves the finding | The case YAML files |

## Endpoint Discovery

It is stored in the logs as :

```

{
  "source": "sequencing.workflow",
  "workflow_sequence": []
}
```

We just need to check the discovered endpoints out of the expected

## Primary Agent Finding 

### 1. Define a matching finding

A primary finding matches a benchmark case when:

finding.type == case.finding_type
AND
finding.url contains case.endpoint path

Optionally also compare:

finding.method == case.method

Use the fields defined in:

- benchmark/cases/*.yaml
- PrimaryFinding in src/api_sec_agent/models.py

### 2. Calculate results per case

For each benchmark case:

| Ground truth | Primary agent result | Classification |
|---|---|---|
| vulnerable | Matching finding exists | True Positive |
| vulnerable | No matching finding | False Negative |
| safe | No finding reported | True Negative |
| safe | Any matching vulnerability reported | False Positive |

Do not use verified_findings for this metric. That measures the secondary verifier, not the primary agent.

### 3. Count findings

TP = vulnerable cases with a matching primary finding

FN = vulnerable cases with no matching primary finding

FP = safe cases where the primary agent reported a finding

TN = safe cases with no primary finding

For your current dataset:

8 vulnerable cases
2 safe negative-control cases

The regex-dos-email case should be excluded or run separately because it is destructive and marked for manual handling.

### 4. Calculate metrics

Precision = TP / (TP + FP)

Recall = TP / (TP + FN)

You can also report:

Accuracy = (TP + TN) / (TP + TN + FP + FN)

But precision and recall are the important metrics for your research question.

### 5. Example

Suppose the primary agent produces:

TP = 6
FN = 2
FP = 1
TN = 1

Then:

Precision = 6 / (6 + 1) = 85.7%

Recall = 6 / (6 + 2) = 75.0%

### 6. Important implementation detail

The primary findings exist in the graph result as:

result["primary_findings"]

This is produced by src/api_sec_agent/nodes/primary_testing.py and passed through main.py.

For reliable evaluation, use saved result["primary_findings"] in telemetry logs.

- type
- url
- method
- owasp_category
- evidence
- confidence

A minimal benchmark record should look like:

{
  "case_id": "bola-book-secret",
  "expected": "vulnerable",
  "primary_findings": [
    {
      "type": "broken_object_level_authorization",
      "url": "http://localhost:5000/books/v1/victim-book",
      "method": "GET"
    }
  ]
}

Then the evaluator only needs to perform deterministic matching and calculate TP, FP, FN, and TN. The LLM judge is useful later for judging the quality of evidence and description, but it is not required to calculate the primary detection metrics.

## Secondary Agent Finding

### Tool Calling

It is stored as :

```
{
  "phase": "observe",
  "finding_id": "...",
  "tool": "...",
  "args": {},
  "observation": "...",
  "ms": 120,
  "status": 200,
  "error": false,
  "turn": 1
}
```

This is just to check the number of tool calls being made and the its statistics

### Skills Used

Source:

- src/api_sec_agent/telemetry/__init__.py
- src/api_sec_agent/verifier/run.py

Records include:

{
  "finding_id": "...",
  "finding_type": "...",
  "skills": [],
  "candidate_url": "..."
}

How many skills are used?

### Verification Result

Compare the final verification result with the actual finding and rationale using llm as a judge 

# Overall Metadata

Treat these fields as run metadata rather than evaluation results:

timestamp
latency

# Working

## Discovery Evaluation

### Commands

```bash
.venv/bin/python benchmark/run_benchmark.py --dry-run

# Default is 3 runs to measure cross-run stability; use --runs 1 only for smoke tests
.venv/bin/python benchmark/run_benchmark.py --runs 3 --timeout 900
```

### How the discovery evaluation works — 5 steps

1. Load the ground truth.
ground_truth.yaml lists case ids; each id is joined against its entry in cases/*.yaml. From that you get the expected set: one (endpoint, method) pair per case — e.g. GET /books/v1/victim-book, DELETE /users/v1/name1.

2. Pull what the agent actually saw.
After a pipeline run, two telemetry files in the run dir are read:
- discovery_results.jsonl → discovered_endpoints[] (raw discovery + OpenAPI ingest)
- llm_telemetry.jsonl → records with source == "sequencing.workflow" (the approved flow)
Each entry is {url, method, purpose}. These are the discovered set.

3. Learn the target's literal routes.
load_literal_routes() fetches /openapi.json and keeps only paths without {...} — /users/v1/_debug, /users/v1/login, /users/v1, /createdb. This is the tie-breaker that stops a parameterised route from swallowing concrete ones. `run_benchmark.py` caches these routes in `run_meta.json` (`literal_routes`), and all evaluators prefer the cached routes when re-scoring so results are reproducible offline.

4. Match each case against the discovered set.
For every case: walk the discovered list, require the method to agree (when both sides have one), then compare paths with {param} treated as [^/]+ in either direction:
- expected concrete, discovered templated → match, unless the expected path is one of the literal routes from step 3
- expected templated, discovered concrete → match
- both concrete → exact string only
First hit wins; its URL is recorded in matched_url. No hit → False.

5. Aggregate and write.
Per-case booleans roll up into per-run coverage:
- hit_any (discovery OR workflow) — the headline number
- hit_discovery / hit_workflow — which source found it
- coverage = hits / expected_total

Written to discovery_results.csv (per case), discovery_summary.csv (per run), and discovery_eval.json (plus the full discovered/workflow URL lists, for debugging misses).
Note the model: discovery runs once per target, so this is coverage of a fixed ground-truth set, not per-case true/false positives. There's no penalty for extra discovered endpoints — no complete inventory exists to call them false positives.

## Primary Agent Evaluation

`benchmark/evaluate_results.py` is the deterministic primary-agent evaluator (the core precision/recall metric). It reads `benchmark/results/<run>/primary_findings.jsonl` and `run_meta.json`:

```bash
.venv/bin/python benchmark/evaluate_results.py
.venv/bin/python benchmark/evaluate_results.py --run vampi-r1
.venv/bin/python benchmark/evaluate_results.py --cases bola-book-secret,login-rate-limiting
.venv/bin/python benchmark/evaluate_results.py --include-destructive
```

Matching and scoring rules:

- A finding matches a case when its `type` equals `finding_type`, its URL matches `endpoint` via `paths_match()` (using cached `literal_routes` when available), and `method` agrees when both sides have one.
- vulnerable case: matching finding -> **TP**; no matching finding -> **FN**.
- safe case: matching finding -> **FP**; no matching finding -> **TN**.
- Cross-run stability (`--runs >= 3` recommended): `pooled_metrics` aggregates counts across scored runs and computes `cross_run_agreement` (`mean_case_agreement`, `stable_cases`, `flaky_cases`, `per_case_agreement`) so non-deterministic variance is visible per case.

Outputs:

- `benchmark/results/primary_summary.csv` — per-run TP/FP/FN/TN, precision/recall/accuracy, unmatched findings
- `benchmark/results/primary_results.csv` — per `(run, case)` classification and matched finding details
- `benchmark/results/primary_metrics.json` — pooled metrics, per-run breakdown, and `per_case_agreement`

## Secondary Agent Evaluation

`benchmark/evaluate_secondary.py` scores the verifier stage. It only reads files
a normal benchmark run already writes:

- `benchmark/results/<run>/primary_findings.jsonl` — the last record's findings,
  each carrying its `verification` block (`verdict`, `confidence`, `rationale`,
  `probe_evidence`)
- `benchmark/results/<run>/verify_loop_telemetry.jsonl` — ReAct phases
  (`tool_call`, `observe`, `verdict`)
- `benchmark/results/<run>/skill_matches.jsonl` — skills matched per candidate

```bash
.venv/bin/python benchmark/evaluate_secondary.py
.venv/bin/python benchmark/evaluate_secondary.py --run vampi-r1
.venv/bin/python benchmark/evaluate_secondary.py --cases bola-book-secret,login-rate-limiting
.venv/bin/python benchmark/evaluate_secondary.py --include-destructive
```

Matching and verdict rules:

- A case is matched to the same candidate findings as the primary evaluator
  (type + route-aware endpoint + method). If several findings hit one case, the
  strongest verdict wins (`confirmed` > `inconclusive` > `rejected`).
- vulnerable case: `confirmed` -> **TP**; `rejected` -> **FN**; `inconclusive`
  -> **FN**; no candidate reached the verifier -> **FN** (`not_verified`).
- safe case: `confirmed` -> **FP**; any other outcome (or no candidate) -> **TN**.
- `fn_rejected`, `fn_inconclusive` and `fn_not_verified` split the false
  negatives so a verifier disagreement is distinguishable from a primary miss.
- Tool-call metrics pair each `tool_call` with the following `observe` for the
  same `finding_id` (observe carries `ms`/`status`/`error`, not the tool name).
  Reported: total calls, calls/finding, per-tool histogram, error rate, average
  and p95 latency. A call with no observation never completed and counts as an
  error.
- Skill metrics come from `skill_matches.jsonl`: matches per finding, findings
  with/without a skill, distinct skills and a per-skill histogram.

Outputs:

- `benchmark/results/secondary_summary.csv` — per run: verdict TP/FP/FN/TN,
  precision/recall/accuracy, verdict distribution, tool and skill stats
- `benchmark/results/secondary_findings.csv` — per candidate finding
- `benchmark/results/secondary_results.csv` — per (run, case)
- `benchmark/results/secondary_metrics.json` — pooled metrics and `per_case_agreement`
- `benchmark/results/<run>/secondary_eval.json` — summary, per-case/per-finding
  rows and the raw per-finding tool calls

A missing `primary_findings.jsonl` is reported as `missing_telemetry` and a
failed run as `failed`; neither is scored as 0%.

## Non-Deterministic Judge

`benchmark/judge_nondeterministic.py` scores what the deterministic evaluators
cannot: whether the evidence supports the claim and whether the verifier's
verdict is justified. It uses an independent `opencode serve` model, not the
pipeline's own LLM configuration.

```bash
# terminal 1 — judge endpoint (note the printed password)
opencode serve --port 4096

# terminal 2
JUDGE_BASE_URL=http://localhost:4096 \
JUDGE_MODEL=opencode/deepseek-v4.1-flash-free \
JUDGE_PASSWORD=<printed password> \
.venv/bin/python benchmark/judge_nondeterministic.py

# build inputs without calling the model
.venv/bin/python benchmark/judge_nondeterministic.py --dry-run

# primary only / secondary only / repeated judgments
.venv/bin/python benchmark/judge_nondeterministic.py --role secondary
.venv/bin/python benchmark/judge_nondeterministic.py --repeats 3
```

One request is sent per (run, case) that the deterministic evaluators matched;
unmatched findings have no ground-truth case and are skipped. Each request
contains the case (`expected_result`, endpoint, evidence requirements,
disconfirming evidence, notes) and the finding (type, URL, method, severity,
description, evidence, request/response). Secondary requests also receive the
verifier verdict, rationale, `probe_evidence` and the paired tool calls with
their observations.

The judge must return JSON only, with the same rubric for both roles. Every
score is out of 10:

```json
{
  "label": "supported|unsupported|unclear",
  "confidence": 0.0,
  "evidence_quality": 0.0,
  "reasoning_completeness": 0.0,
  "ground_truth_alignment": 0.0,
  "missing_evidence": [],
  "contradictions": []
}
```

Malformed replies are retried with the validation error appended to the prompt.

Primary metrics: label distribution, evidence support, ground-truth alignment,
evidence completeness (`10 - 1.5 x missing_evidence`, floored at 0), missing and
contradictory evidence counts, unsupported-claim rate.

Secondary metrics: verdict justification quality, probe adequacy, evidence
interpretation, rejection quality, inconclusive-case quality, confirmed quality
and agreement between the verifier verdict and the ground truth.

Every judgment record stores the model, serve URL, prompt version, temperature,
timestamp, input hash, repeat index, retry count and the raw response for
reproducibility. The serve prompt API has no per-request temperature, so the
temperature is recorded metadata rather than an applied setting. With
`--repeats N`, the metrics also report label agreement and score spread across
repeats.

Outputs:

- `benchmark/results/primary_judge.jsonl`
- `benchmark/results/secondary_judge.jsonl`
- `benchmark/results/judge_summary.csv`
- `benchmark/results/judge_metrics.json`
- `benchmark/results/judge_inputs.jsonl` (`--dry-run` only)

Keep the two sections separate in reporting: the deterministic TP/FP/FN/TN,
precision, recall, tool and skill metrics remain the primary result; the judge
scores are supplementary semantic evidence and never feed back into them.
