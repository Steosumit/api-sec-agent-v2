
# Evaluating LLMs for Real-World Web Vulnerability Detection
_source_: https://arxiv.org/html/2606.21397v1

Detection is viable but depends on :
- choice of model
- prompt
- source code

Specific prompts perform better that low effort prompts. However, the model choice also plays a role, as Claude achieves the highest detection rates with both specific prompts, while MiniMax’s advanced specific prompt performs the worst, but its *simple general* performs best.

## Comparison with Traditional Static Analysis Vulnerability Detection

For comparison of the LLM-based vulnerability detection approach with traditional static analysis, we additionally analyzed all vulnerable plugins using Semgrep. Semgrep is a widely used static analysis tool that detects vulnerabilities by matching semantic and syntactic code patterns. We used the free Semgrep Community Edition to scan each vulnerable plugin.

None of the known baseline vulnerabilities listed in Table˜1 were correctly identified. However, similar to the LLM-based approach, additional findings were reported. Semgrep reported 8 issues for formgent plugin, 7 for responsive-lightbox, and 4 for w3-total-cache. No findings were reported for the popup-builder-block plugin. *In contrast, our LLM-based approach was able to identify three of four vulnerabilities with a detection rate up to 63%*. This suggests that LLMs can complement traditional SAST approaches. *We note that Semgrep depends heavily on the quality of the rules used*, and a higher detection rate may be possible with custom or more advanced rule sets than the available p/php, p/security-audit, and p/wordpress.


# Writing Effective tools 
_source_: https://modelcontextprotocol.info/docs/tutorials/writing-effective-tools/


# Architecture Comparison

Comparing the two architectural approaches on their own merits (independent of which is "better" — they solve different problems).
Approach A — Xalgorix: agent-driven methodology engine
Advantages
- Adaptive depth: the agent decides what to probe next based on what it just saw. A 200 on a no-auth request automatically triggers the next logical test (delete another user's object) without a human mapping it. Matches how a real pentester reasons.
- Chaining & re-entry: one finding can feed another (find token leak → re-use it → escalate privilege). Static pipelines can't naturally backtrack.
- Fewer hardcoded rules: build_probes()'s pattern table is replaced by the model's judgment, so it generalizes to novel/finding types we didn't pre-code.
- Coverage of a full methodology: 22 phases encode the whole testing playbook, so rarely-used steps (multi-signature, PoC persistence) still run.
- Hand-off state: a methodology state engine gives a clear audit trail of why each phase executed.
Disadvantages
- Cost & latency: every adaptive probe + reasoning step is a token round-trip; can burn budget on dead ends (the agent explores, not just verifies).
- Unpredictability / flakiness: malformed tool calls, loops, wrong tool choices → need strong guards (tolerant parsing, recursion caps, rescue paths). Harder to reason about.
- Harder to tune & debug: behavior is emergent, not a fixed sequence. Reproducibility suffers.
- Counter: 22-phase state engines over-test; a "small" target doesn't need 22 phases, but the engine always walks the whole path.
Our approach — static LangGraph pipeline
Advantages
- Determinism & reproducibility: fixed discovery → sequencing → primary → verification → report. Same input → similar output; much easier to debug, test, and unit-test (as we did).
- Expected cost/latency: bounded number of LLM calls per step; no runaway exploration. Cheaper per run, especially with local Ollama for primary.
- Predictable tool use: probes are fixed, rule-based; the tool-enhanced parts (discovery, verification) are wired to specific Json→tool steps and are strictly scoped, not open-ended.
- Testability: pipeline is easy to reason about, add unit/integration/regression tests, gate CI on.
- Human-in-the-loop fits naturally: sequencing asks the user once, deterministically; verification degrades to needs_review for a human rather than looping.
- Simplicity / maintainability: less moving parts → easier for a solo build; fewer surprises in prod.
Disadvantages
- Shallow coverage: fixed one-pass graph → misses chained/dependent bugs; no re-entry on new evidence.
- Hardcoded logic: probe tables & rule-merge encode our guesses; unknown finding types slip through (or fall to needs_review).
- No self-directed follow-up: primary testing isn't agentic, so it won't improvise.
- More maintenance per finding type: each new detection needs a new rule/probe entry.
Bottom line
- Xalgorix = right for breadth & adaptability — a "pentester in a box" that explores broadly and chains. It risks cost/latency/flakiness and needs heavy agentic reliability engineering.
- Our = right for determinism, cost, testability, and a bounded HITL flow — a well-scoped tester that checks what we tell it to and verifies it; less innovative, cheaper, more contestable.
For an API security agent, the pragmatic best is hybrid: keep the deterministic pipeline as the guaranteed baseline (verifier with a rescue path), but graduate selected bottlenecks to tool-agents — the verifier already is stage 3's agent; adding an agentic primary and a finding→re-probe feedback edge would recapture most of Xalgorix's adaptive value while retaining deterministic fallbacks.
Which bottleneck do you want to hybridize next? Candidates:
1. Make primary_testing a tool-using agent (probe/chains states itself).
2. Add a verification→primary feedback loop in the graph (re-probe on new evidence, not just one-shot).
3. Keep primary fixed, only add PDF + nuclei/sqlmap breadth.
Tell me your priority and I'll fold it into the plan.

# Optimizing Tool calls

1. Principle of least tools: Don't give an agent more capability than the job requires.
    - Restricted tool registry
    ```python
    main_tools = {
    recon,
    exploit,
    browser,
    terminal,
    report_vulnerability,
    spawn_agent,
    ...
}

verifier_tools = {
    http,
    terminal,
    browser,
    notes,
    web_search,
    oob,
    submit_verdict
}
    ```

2. Use tool call and duration budget to prevent stuck conditions

3. 