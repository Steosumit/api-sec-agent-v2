# Benchmarking Progress Report — API Security Agent

> **One-line takeaway:** Discovery is solved (100%); detection is precise but narrow (14% recall).
> The bottleneck is no longer *finding endpoints* — it is *sequencing multi-step attacks and naming them correctly*.
>
> Target: **VAmPI** `http://localhost:5000` (`vulnerable=1`) · Scored: **9 cases** (7 vulnerable + 2 safe) · Runs scored: **2 of 3** (`vampi-r1`, `vampi-r2`; `r3` excluded — missing telemetry) · Date: **14 Dec 2026**

**How to present:** 10 slides below, ~30 seconds each. Diagrams are the slides; text is the speaker note.

---

## Slide 1 — What is being benchmarked?

The agent is a 5-stage LangGraph pipeline. The benchmark scores **each stage separately**, so a failure tells us *where* it happened — not just that it happened.

```mermaid
flowchart LR
    subgraph AGENT["Agent pipeline (src/api_sec_agent/)"]
        D["1 Discovery<br/>ffuf · browser MCP · OpenAPI · nuclei"]
        S["2 Sequencing<br/>LLM workflows + HITL gate"]
        P["3 Primary testing<br/>stateful exec + LLM analysis"]
        V["4 Secondary verifier<br/>ReAct re-probe per finding"]
        R["5 Reporting<br/>Markdown + HTML, OWASP-mapped"]
        D --> S --> P --> V --> R
    end
    subgraph BENCH["Benchmark overlay (benchmark/)"]
        E1["Discovery eval<br/>coverage"]
        E2["Primary eval<br/>precision / recall"]
        E3["Verifier eval<br/>verdicts · tools · skills"]
        E4["LLM judge<br/>evidence quality /10"]
    end
    D -.-> E1
    P -.-> E2
    V -.-> E3
    P & V -.-> E4
```

**Say:** “We don’t score the final report as one blob. Discovery, primary detection, verification, and evidence quality each get their own metric.”

---

## Slide 2 — Benchmark harness built (the progress)

In ~3 days (9–12 Dec) a full, reproducible benchmark was built around the existing pipeline — runner, ground truth, 3 deterministic evaluators, and an independent LLM judge.

```mermaid
flowchart TD
    GT["Ground truth<br/>ground_truth.yaml + cases/*.yaml<br/>10 cases · evidence required · disconfirmers"]
    RUN["run_benchmark.py<br/>seeds VAmPI · runs pipeline ×N · caches literal routes"]
    TEL["Telemetry per run (results/vampi-rN/)<br/>discovery_results.jsonl · llm_telemetry.jsonl<br/>primary_findings.jsonl · verify_loop_telemetry.jsonl · skill_matches.jsonl"]
    GT --> RUN --> TEL
    TEL --> A1["evaluate: discovery<br/>hit_any / hit_discovery / hit_workflow"]
    TEL --> A2["evaluate_results.py<br/>TP/FP/FN/TN · precision · recall · stability"]
    TEL --> A3["evaluate_secondary.py<br/>verdicts · tool calls · skill use"]
    A1 --> OUT["CSVs + metrics.json<br/>per-run + pooled + per-case agreement"]
    A2 --> OUT
    A3 --> OUT
    A2 --> J["judge_nondeterministic.py<br/>independent model via opencode serve<br/>evidence · reasoning · alignment /10"]
    A3 --> J --> OUT
```

Key design choices that make scores trustworthy:

| Choice | Why it matters |
|---|---|
| **Route-aware matching** (`{param}` ≈ one segment, literal routes cached in `run_meta.json`) | `/users/v1/{username}` matches `/users/v1/name2`, but literal `/users/v1/login` cannot swallow it |
| **Strict TP rule** — type **and** endpoint **and** method must match | No credit for “right endpoint, wrong bug” — this is why recall is honest |
| **Safe negative controls** (2 cases) | Catches false alarms, e.g. a 204 that is *not* an IDOR |
| **Repeat runs (×3 planned)** | Separates stable misses from flaky ones |
| **Destructive case excluded** (`regex-dos-email`, wedges the app) | Automated runs stay repeatable; it runs last, manually |
| **Unmatched ≠ false positive** | Case set is a sample, not a full inventory — extra findings are counted, not penalised |

**Say:** “The harness itself is a deliverable: anyone can re-run it, re-score offline from cached routes, and get the same numbers.”

---

## Slide 3 — Ground truth: the exam paper

```mermaid
flowchart LR
    subgraph VULN["7 vulnerable cases scored"]
        direction TB
        B1["bola-book-secret · BOLA · high"]
        B2["unauthorized-password-change · Broken Auth · high"]
        B3["user-enumeration · Broken Auth · medium"]
        B4["mass-assignment-admin · BOPLA · critical"]
        B5["excessive-data-exposure-debug · BOPLA · high"]
        B6["sql-injection-username · Injection · critical"]
        B7["login-rate-limiting · Resource Consumption · medium"]
    end
    subgraph SAFE["2 safe controls"]
        direction TB
        N1["neg-nonadmin-delete-user<br/>DELETE must fail 401/403"]
        N2["neg-put-email-not-idor<br/>JWT subject wins, not path"]
    end
    X["Excluded: regex-dos-email<br/>destructive · manual only"]
    VULN & SAFE & X --> T["9 scored per run<br/>7 vulnerable + 2 safe"]
```

Each case YAML carries prerequisites, exact steps, **evidence required**, and **disconfirming evidence** — e.g. mass-assignment only counts if `_debug` shows `"admin": true` *and* the admin-only DELETE succeeds. Storing a flag alone is not proof.

**Say:** “Every case is a mini exploit recipe with a pass/fail evidence bar — not just a CVSS label.”

---

## Slide 4 — Progress timeline

```mermaid
timeline
    title Benchmarking build — 6 to 12 Dec 2026
    2026-12-06 : Sequencing fixes · note tool for context persistence
    2026-12-07 : Prompts centralised in YAML · ffuf/nuclei execution fixes
    2026-12-09 : Ground-truth cases added (aa851df)<br/>Benchmark runner + discovery evaluation (e4aa92d)<br/>Methodology documented (5274fc5)
    2026-12-11 : Full runs r1–r3 executed (76–137 min each)<br/>Primary + secondary deterministic evaluators scored<br/>LLM judge run (2 repeats, 0 failures)
    2026-12-12 : Discovery evals finalised (d3139b8)<br/>This report
```

| Milestone | Evidence |
|---|---|
| Case library + runner | `benchmark/cases/*.yaml`, `benchmark/run_benchmark.py` |
| Deterministic scoring (3 levels) | `evaluate_results.py`, `evaluate_secondary.py`, discovery in runner |
| Semantic scoring | `judge_nondeterministic.py` + `judge_metrics.json` |
| Repeat-run stability analysis | `cross_run_agreement` in `primary_metrics.json` (mean agreement 88.9%) |

**Say:** “Week 1 was agent plumbing; the benchmark landed on the 9th and produced scored, repeatable results by the 11th.”

---

## Slide 5 — Headline results: the funnel

Discovery is perfect. Every stage after it leaks cases. This single funnel is the whole story:

```mermaid
flowchart TD
    F1["Endpoints discovered<br/><b>13 raw → 9/9 ground-truth endpoints (100%)</b><br/>both runs identical"]
    F2["In approved workflow<br/><b>4/9 (44%)</b> — sequencing drops most targets"]
    F3["Primary findings produced<br/><b>33 (r1) · 70 (r2)</b> — volume grows, matched TP does not"]
    F4["Strictly matched TP<br/><b>1 per run</b> (different case each run)"]
    F5["Verifier confirms matched TP<br/><b>1/1</b> · judge: supported, 8.5–9.5/10"]
    F1 --> F2 --> F3 --> F4 --> F5
    style F1 fill:#4FB286,color:#000
    style F2 fill:#E8A33D,color:#000
    style F4 fill:#E15554,color:#000
    style F5 fill:#5B8DEF,color:#000
```

```mermaid
xychart-beta
    title "Coverage by stage (%) — pooled r1+r2"
    x-axis ["Discovery", "Workflow", "Primary recall", "Safe-case accuracy"]
    y-axis "Percent" 0 --> 100
    bar [100, 44, 14, 100]
```

| Metric (per run, both runs identical) | r1 | r2 | Pooled |
|---|---|---|---|
| Discovery coverage (hit_any) | 9/9 · **100%** | 9/9 · **100%** | 100% |
| Workflow coverage | 4/9 · 44% | 4/9 · 44% | 44% |
| Precision | **100%** (1 TP, 0 FP) | **100%** | 100% |
| Recall | **14.3%** (1/7) | **14.3%** | 14.3% |
| Accuracy | 33.3% (3/9) | 33.3% | 33.3% |
| Safe controls | 2/2 TN | 2/2 TN | 4/4 TN |

> ⚠️ Read precision carefully: 100% rests on a single TP per run. The honest headline is **“never wrong when it strictly matches, but it rarely strictly matches.”**

**Say:** “If you remember one slide: 100 → 44 → 14. Finding endpoints is done; turning them into correct, named findings is the work ahead.”

---

## Slide 6 — Per-case scorecard

✅ TP · ❌ FN (stable miss) · 🔀 flaky (1 of 2 runs) · TN = correctly silent on safe case

| Case | Expected | r1 | r2 | Pattern |
|---|---|---|---|---|
| `user-enumeration` | vulnerable | ✅ TP | ❌ FN | 🔀 flaky |
| `excessive-data-exposure-debug` | vulnerable | ❌ FN | ✅ TP | 🔀 flaky |
| `bola-book-secret` | vulnerable | ❌ | ❌ | stable miss |
| `unauthorized-password-change` | vulnerable | ❌ | ❌ | stable miss |
| `mass-assignment-admin` | vulnerable | ❌ | ❌ | stable miss |
| `sql-injection-username` | vulnerable | ❌ | ❌ | stable miss |
| `login-rate-limiting` | vulnerable | ❌ | ❌ | stable miss |
| `neg-nonadmin-delete-user` | safe | ✅ TN | ✅ TN | stable correct |
| `neg-put-email-not-idor` | safe | ✅ TN | ✅ TN | stable correct |

Stability: **7/9 cases stable, 2 flaky, mean agreement 88.9%.** The low score is *systematic*, not random — the same 5 cases are missed every run.

Critical clue — the agent often **visited** the endpoint but didn’t name the bug (endpoint hits in `primary_results.csv`):

| Missed case | Endpoint hits r1 → r2 | Diagnosis |
|---|---|---|
| `login-rate-limiting` | 13 → 14 hits, 0 matched | Hits endpoint constantly; never frames “no 429 after 20+ tries” as `missing_rate_limiting` |
| `mass-assignment-admin` | 6 → 11 hits, 0 matched | Registers users but never the `admin:true` → privileged-action proof chain |
| `bola-book-secret`, `sql-injection`, `unauthorized-password-change` | 0 hits | Never exercised as cross-user / injection / re-login sequences |

**Say:** “Two cases flip between runs; five never land. And for two of those five, the agent was standing on the right endpoint — it just never said the right sentence.”

---

## Slide 7 — Where quality is high: verifier + judge

When a finding *does* match, everything downstream works. The verifier is not the bottleneck — it is starved.

```mermaid
flowchart LR
    subgraph P["Primary"]
        P1["33–70 findings/run<br/>mostly information_disclosure<br/>22/33 in r1 · 38/70 in r2"]
    end
    subgraph V["Verifier (secondary)"]
        V1["Re-probes each candidate<br/>132 + 313 tool calls · ~4.2/finding<br/>error rate 0–1.6%"]
        V2["Verdicts r1: 31 conf · 2 rej<br/>r2: 63 conf · 6 rej · 1 inconcl"]
        V3["Skills: idor + business_logic only<br/>28/33 · 52/70 findings matched<br/>ssrf / path_traversal unused here"]
    end
    subgraph J["LLM judge (independent)"]
        J1["Matched TPs only: n=4 primary + 4 secondary<br/>100% supported · 0 unsupported"]
        J2["Evidence 8.8–9.0/10 · alignment 9.3/10<br/>Reasoning 6.5 → 8.5 after verification"]
    end
    P --> V --> J
    style J1 fill:#4FB286,color:#000
```

| Layer | Result | Interpretation |
|---|---|---|
| Primary (strict) | P 100% · R 14.3% | Conservative + type drift: generic labels (`information_disclosure`, `security_misconfiguration`) instead of expected types |
| Verifier case-level | Identical P/R — all 6 FN/run are `fn_not_verified` | Misses happen *before* the verifier; 0 FN are verifier rejections |
| Verifier mechanics | 445 tool calls pooled, 1.1% errors, avg ~6 ms recorded | ReAct loop is reliable and fast on what it receives |
| LLM judge | Evidence 8.75→9.0/10, GT alignment 9.25/10, verdict correctness 100%, repeat agreement 100% | Matched findings are genuinely evidenced; verifier reasoning (8.5) beats primary (6.5) |

Caveats: judge **n is tiny** (1 matched finding per run × 2 repeats) — it validates quality-of-hit, not breadth. Run cost is high: **76 min (r1)** and **137 min (r2)** wall-clock.

**Say:** “The verifier and judge agree: when we hit, we hit cleanly. The problem is we hit once per run — and we generate 33 to 70 candidates to get it.”

---

## Slide 8 — Diagnosis: three bottlenecks

```mermaid
flowchart TD
    subgraph B1["Bottleneck 1 — Sequencing gap (44%)"]
        S1["Discovery finds 9/9, workflow keeps 4/9<br/>→ 5 targets never get an approved attack path"]
    end
    subgraph B2["Bottleneck 2 — Type drift (noise ↑, TP flat)"]
        S2["Findings 33 → 70 across runs, TP stays 1<br/>generic information_disclosure dominates<br/>→ right endpoint, wrong name = FN under strict rule"]
    end
    subgraph B3["Bottleneck 3 — Multi-step state missing"]
        S3["BOLA needs victim-create → attacker-read<br/>Mass-assign needs register → _debug → DELETE<br/>Pwd-change needs PUT → login-as-victim<br/>SQLi needs true/false pair · Rate-limit needs 20× burst<br/>→ single-step probing cannot produce the evidence"]
    end
    B1 & B2 & B3 --> OUT["Recall stuck at 14.3%<br/>Precision 100% · Safe controls perfect"]
```

**Say:** “Three fixes, in order: put more targets into workflows, teach the primary agent the exact type vocabulary, and give it scripted multi-step plays for the five stable misses.”

---

## Slide 9 — Future improvements (expected impact)

Targets below are **goals to verify next benchmark**, not promises. Each maps to a measured bottleneck above.

```mermaid
flowchart LR
    subgraph NOW["Next — recall (biggest lever)"]
        direction TB
        F1["1. Multi-step playbooks per stable FN<br/>BOLA 2-token chain · pwd-change re-login<br/>mass-assign proof chain · SQLi pair · 20× rate burst"]
        F2["2. Type-taxonomy alignment<br/>decision rules/examples mapping<br/>information_disclosure → expected OWASP type<br/>+ dedupe cap on candidates"]
        F3["3. Sequencing coverage<br/>require workflow to cover discovered<br/>ground-truth-class endpoints (44% → 80%+)"]
    end
    subgraph MID["Then — verifier breadth + speed"]
        direction TB
        F4["4. Skills for injection / auth / rate-limit<br/>today: only idor + business_logic fire"]
        F5["5. Performance budget<br/>pruning + timeouts (Task.md)<br/>76–137 min/run → target under 30 min<br/>fix r3 missing-telemetry reproducibility"]
    end
    subgraph LATER["Later — generalisation"]
        direction TB
        F6["6. Second target: DVAPI (primary)<br/>+ crAPI cross-validation"]
        F7["7. Grow case set + full inventory<br/>so unmatched findings can be judged<br/>FP vs real-but-unlabelled"]
    end
    NOW --> MID --> LATER
```

| # | Improvement | Bottleneck | Metric it should move |
|---|---|---|---|
| 1 | Scripted multi-step sequences for the 5 stable FN cases | State / evidence chain | Recall 14% → **≥50% target** |
| 2 | Primary prompt: type decision table + examples; suppress generic duplicates | Type drift (33→70 findings, TP=1) | Unmatched ↓, TP ↑ without FP ↑ |
| 3 | Sequencing must include all discovered in-scope endpoints | 44% workflow coverage | Workflow coverage → 80%+ |
| 4 | New verifier skills: injection, broken-auth, rate-limiting | Only 2/4 skills ever fire | `fn_not_verified` ↓ as primary improves |
| 5 | Pruning, anti-stuck timeouts, telemetry fix (r3) | 76–137 min/run; 1/3 runs unscored | Runtime ↓, 3/3 runs scored |
| 6 | Benchmark DVAPI + crAPI with same harness | Single-target risk (VAmPI only) | Cross-target recall/precision |
| 7 | Larger labelled inventory | Judge n=4; unmatched unjudged | Judge coverage ↑, true FP rate known |

**Say:** “We are not tuning the verifier — it already scores 8.5–9/10. We are feeding it more, better-named, multi-step candidates, then proving the same numbers on a second target.”

---

## Slide 10 — Risks, caveats & reproducibility

```mermaid
flowchart TD
    R1["Small-n risk<br/>precision & judge rest on 1 TP/run"]
    R2["Single target<br/>VAmPI vulnerable=1 only"]
    R3["Non-determinism<br/>findings 33→70 · 2 flaky cases"]
    R4["Cost<br/>~2 hrs/run at current budget"]
    R1 & R2 & R3 & R4 --> MIT["Mitigation already in<br/>harness design: ×3 repeats<br/>safe controls · destructive<br/>case isolated · offline re-score"]
```

| Caveat | Impact on conclusions |
|---|---|
| `vampi-r3` = `missing_telemetry`, excluded (not scored 0%) | Pooled metrics rest on 2 runs — treat as preliminary |
| Unmatched findings (31 / 64) may include real bugs outside the 9-case sample | Recall is a *lower bound* on usefulness; precision cannot be overstated |
| Strict type+URL+method matching | A finding with the right bug but wrong type string scores FN — intentional, and Fix #2 targets it |
| Judge sees only matched findings | Evidence-quality scores (8.8–9.0/10) describe hits only, not the 33–70 candidate stream |

**Reproduce (from repo root):**

```bash
.venv/bin/python benchmark/run_benchmark.py --runs 3 --timeout 900   # full runs (long)
.venv/bin/python benchmark/evaluate_results.py                        # primary P/R
.venv/bin/python benchmark/evaluate_secondary.py                      # verifier + tools + skills
opencode serve --port 4096                                            # judge endpoint (terminal 1)
JUDGE_BASE_URL=http://localhost:4096 JUDGE_MODEL=opencode/deepseek-v4.1-flash-free \
  .venv/bin/python benchmark/judge_nondeterministic.py                # LLM judge (terminal 2)
```

**Sources:** `benchmark/results/{discovery,primary,secondary}_summary.csv`, `*_metrics.json`, `judge_metrics.json` (generated 11 Dec 2026) · `benchmark/ground_truth.yaml` + `benchmark/cases/*.yaml` · methodology in `docs/Benchmarking.md`.

---

### Bottom line for the audience

> **Discovery 100% · Workflow 44% · Recall 14% · Precision 100% · Verifier/judge quality ~9/10 where it fires.**
> The benchmark harness is built and repeatable. The next milestone is recall: multi-step playbooks + type alignment, re-measured on VAmPI, then DVAPI/crAPI.
