# Expected Directory Structure

```
benchmark/
├── cases/
│   ├── bola.yaml        ← ground truth per case
│   └── broken_auth.yaml
├── run_benchmark.py     ← calls main.py via subprocess
├── evaluate_results.py  ← LLM judge scores each run
└── results/
    ├── bola-r1/
    │   ├── agent_output.txt
    │   └── llm_telemetry.jsonl
    └── results.csv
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

For reliable evaluation, save result["primary_findings"] as JSON for every run. Do not parse only the printed text from main.py, because the printed output loses structured fields such as:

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

Compare the final verification result with the actual finding and rationale 

# Overall Metadata

Treat these fields as run metadata rather than evaluation results:

timestamp
latency

# Working

## Discovery Evaluation

### Commands

```bash
.venv/bin/python benchmark/run_benchmark.py --dry-run

.venv/bin/python benchmark/run_benchmark.py --runs 1 --timeout 900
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
load_literal_routes() fetches /openapi.json and keeps only paths without {...} — /users/v1/_debug, /users/v1/login, /users/v1, /createdb. This is the tie-breaker that stops a parameterised route from swallowing concrete ones.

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