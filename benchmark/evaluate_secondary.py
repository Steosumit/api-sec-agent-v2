#!/usr/bin/env python3
"""Deterministic evaluator for the secondary (verifier) agent.

The primary evaluator (``evaluate_results.py``) asks *did the pipeline report the
right vulnerability*.  This evaluator asks *what happened when the verifier looked
at it*: how many tool calls it made, which skills it pulled in, and whether its
verdict agrees with the ground truth.

Sources per run dir (all written by a normal benchmark run):

* ``primary_findings.jsonl``      — findings with their ``verification`` block
* ``verify_loop_telemetry.jsonl`` — ReAct phases: tool_call / observe / verdict
* ``skill_matches.jsonl``         — skills matched per candidate finding

Usage
-----
    python benchmark/evaluate_secondary.py
    python benchmark/evaluate_secondary.py --run vampi-r1
    python benchmark/evaluate_secondary.py --cases bola-book-secret
    python benchmark/evaluate_secondary.py --include-destructive

Outputs
-------
    benchmark/results/secondary_summary.csv    per run
    benchmark/results/secondary_findings.csv   per candidate finding
    benchmark/results/secondary_results.csv    per (run, case)
    benchmark/results/secondary_metrics.json   pooled metrics
    benchmark/results/<run>/secondary_eval.json
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH_DIR))

from run_benchmark import (  # noqa: E402
    DEFAULT_GROUND_TRUTH,
    RESULTS_DIR,
    _load_run_meta,
    load_cases,
    load_literal_routes,
    resolve_literal_routes,
)

from evaluate_results import (  # noqa: E402
    _matches_for,
    _norm,
    _ratio,
    cross_run_agreement,
    load_primary_findings,
)

VERDICTS = ("confirmed", "rejected", "inconclusive")
_VERDICT_PRIORITY = {"confirmed": 0, "inconclusive": 1, "rejected": 2}


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out: list[dict] = []
    try:
        with path.open() as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    out.append(obj)
    except OSError:
        return []
    return out


def load_loop_records(run_dir: Path) -> list[dict]:
    return _read_jsonl(run_dir / "verify_loop_telemetry.jsonl")


def load_skill_records(run_dir: Path) -> list[dict]:
    return _read_jsonl(run_dir / "skill_matches.jsonl")


# --------------------------------------------------------------------------- #
# Telemetry aggregation
# --------------------------------------------------------------------------- #
def _verdict_of(finding: dict) -> str:
    """Return the verifier verdict, falling back to the finding status."""
    verification = finding.get("verification")
    if isinstance(verification, dict):
        verdict = _norm(verification.get("verdict")).lower()
        if verdict in VERDICTS:
            return verdict
    status = _norm(finding.get("status")).lower()
    if status == "verified":
        return "confirmed"
    if status == "false_positive":
        return "rejected"
    if status == "needs_review":
        return "inconclusive"
    return "not_verified"


def _confidence_of(finding: dict) -> float | str:
    verification = finding.get("verification")
    if isinstance(verification, dict) and verification.get("confidence") is not None:
        return verification.get("confidence")
    return finding.get("confidence", "")


def _rationale_of(finding: dict) -> str:
    verification = finding.get("verification")
    if isinstance(verification, dict):
        return _norm(verification.get("rationale"))
    return ""


def _probe_evidence_count(finding: dict) -> int:
    verification = finding.get("verification")
    if not isinstance(verification, dict):
        return 0
    probe = verification.get("probe_evidence")
    if isinstance(probe, list):
        return len(probe)
    return 1 if probe else 0


def tool_stats_by_finding(records: list[dict]) -> dict[str, dict]:
    """Pair ``tool_call`` phases with the following ``observe`` for each finding.

    ``observe`` records carry ``ms``/``status``/``error`` but not the tool name,
    so the call is paired by file order within the same ``finding_id``.
    """
    pending: dict[str, list[dict]] = defaultdict(list)
    calls_by_finding: dict[str, list[dict]] = defaultdict(list)
    turns: dict[str, int] = defaultdict(int)

    for rec in records:
        fid = _norm(rec.get("finding_id"))
        phase = _norm(rec.get("phase"))
        try:
            turn = int(rec.get("turn")) if rec.get("turn") is not None else 0
        except (TypeError, ValueError):
            turn = 0
        if turn:
            turns[fid] = max(turns[fid], turn)

        if phase == "tool_call":
            call = {
                "tool": _norm(rec.get("tool")) or "?",
                "args": rec.get("args"),
                "turn": turn,
                "ms": None,
                "status": None,
                "error": False,
                "observed": False,
            }
            calls_by_finding[fid].append(call)
            pending[fid].append(call)
        elif phase == "observe":
            call = next((c for c in pending.get(fid, []) if not c["observed"]), None)
            if call is None:
                continue
            call["observed"] = True
            call["ms"] = rec.get("ms")
            call["status"] = rec.get("status")
            call["error"] = bool(rec.get("error"))
            call["observation"] = rec.get("observation")

    out: dict[str, dict] = {}
    for fid in set(calls_by_finding) | set(turns):
        calls = calls_by_finding.get(fid, [])
        latencies = [
            c["ms"] for c in calls if isinstance(c.get("ms"), (int, float))
        ]
        out[fid] = {
            "calls": calls,
            "tool_calls": len(calls),
            "tool_counts": dict(Counter(c["tool"] for c in calls)),
            # A call with no matching observe never completed (tool error or the
            # loop hit its deadline before the tool ran).
            "tool_errors": sum(1 for c in calls if c["error"] or not c["observed"]),
            "unobserved": sum(1 for c in calls if not c["observed"]),
            "latencies": latencies,
            "turns": turns.get(fid, 0),
        }
    return out


def skills_by_finding(records: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for rec in records:
        fid = _norm(rec.get("finding_id"))
        if not fid:
            continue
        entry = out.setdefault(fid, {"skills": [], "candidate_url": ""})
        entry["candidate_url"] = entry["candidate_url"] or _norm(rec.get("candidate_url"))
        seen = {s.get("id") for s in entry["skills"] if isinstance(s, dict)}
        for skill in rec.get("skills") or []:
            if isinstance(skill, dict) and skill.get("id") not in seen:
                entry["skills"].append(skill)
                seen.add(skill.get("id"))
    return out


def _p95(values: list[float]) -> float | None:
    vals = sorted(v for v in values if isinstance(v, (int, float)))
    if not vals:
        return None
    idx = min(len(vals) - 1, int(round(0.95 * (len(vals) - 1))))
    return round(float(vals[idx]), 1)


def _counts_str(counter: Counter) -> str:
    return ";".join(f"{key}:{count}" for key, count in sorted(counter.items()))


def _pick_match(matches: list[dict]) -> dict:
    """Prefer the strongest verdict when several findings hit the same case."""
    if not matches:
        return {}
    return sorted(matches, key=lambda f: _VERDICT_PRIORITY.get(_verdict_of(f), 3))[0]


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
def _finding_rows(
    run_id: str,
    findings: list[dict],
    stats: dict[str, dict],
    skills: dict[str, dict],
    cases: list[dict],
    literal_routes: frozenset[str],
) -> list[dict]:
    rows: list[dict] = []
    for finding in findings:
        fid = _norm(finding.get("id"))
        stat = stats.get(fid, {})
        skill = skills.get(fid, {})
        calls = stat.get("calls", [])
        latencies = stat.get("latencies", [])
        matched_case = ""
        for case in cases:
            if finding in _matches_for(case, [finding], literal_routes):
                matched_case = _norm(case.get("id"))
                break
        rows.append(
            {
                "run_id": run_id,
                "finding_id": fid,
                "finding_type": _norm(finding.get("type")),
                "severity": _norm(finding.get("severity")),
                "owasp_category": _norm(finding.get("owasp_category")),
                "url": _norm(finding.get("url")),
                "method": _norm(finding.get("method")),
                "status": _norm(finding.get("status")),
                "verdict": _verdict_of(finding),
                "confidence": _confidence_of(finding),
                "probe_evidence_count": _probe_evidence_count(finding),
                "turns": stat.get("turns", 0),
                "tool_calls": stat.get("tool_calls", 0),
                "tool_counts": _counts_str(Counter(stat.get("tool_counts", {}))),
                "tool_errors": stat.get("tool_errors", 0),
                "avg_tool_ms": round(statistics.fmean(latencies), 1) if latencies else "",
                "skills_count": len(skill.get("skills", [])),
                "skills": ";".join(
                    _norm(s.get("id")) for s in skill.get("skills", []) if isinstance(s, dict)
                ),
                "candidate_url": skill.get("candidate_url", ""),
                "matched_case_id": matched_case,
                "rationale": _rationale_of(finding),
                "_calls": calls,
            }
        )
    return rows


def evaluate_run(
    run_id: str,
    cases: list[dict],
    run_dir: Path,
    literal_routes: frozenset[str] = frozenset(),
) -> tuple[dict, list[dict], list[dict]]:
    findings = load_primary_findings(run_dir)
    meta = _load_run_meta(run_dir)
    failed = bool(meta.get("timed_out")) or meta.get("exit_code") not in (0, None)

    loop_records = load_loop_records(run_dir)
    skill_records = load_skill_records(run_dir)
    stats = tool_stats_by_finding(loop_records)
    skills = skills_by_finding(skill_records)

    status = "ok"
    error = ""
    if findings is None:
        status = "missing_telemetry"
        error = "no primary_findings.jsonl — rerun the pipeline with this evaluator's runner"
    elif failed:
        status = "failed"
        error = (
            f"pipeline timed out after {meta.get('duration_s', '?')}s"
            if meta.get("timed_out")
            else f"pipeline exited with code {meta.get('exit_code')}"
        )

    finding_rows = (
        _finding_rows(run_id, findings, stats, skills, cases, literal_routes)
        if findings is not None else []
    )

    case_rows: list[dict] = []
    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    fn_reasons = Counter()

    if findings is not None:
        for case in cases:
            expected = _norm(case.get("_expected")).lower() or "vulnerable"
            matches = _matches_for(case, findings, literal_routes)
            hit = _pick_match(matches)
            verdict = _verdict_of(hit) if hit else "not_verified"
            fid = _norm(hit.get("id")) if hit else ""

            if expected == "safe":
                classification = "FP" if verdict == "confirmed" else "TN"
            else:
                classification = "TP" if verdict == "confirmed" else "FN"
                if classification == "FN":
                    fn_reasons[verdict] += 1
            counts[classification] += 1

            stat = stats.get(fid, {})
            skill = skills.get(fid, {})
            case_rows.append(
                {
                    "run_id": run_id,
                    "case_id": _norm(case.get("id")),
                    "expected": expected,
                    "classification": classification,
                    "verdict": verdict,
                    "candidate_present": bool(hit),
                    "finding_id": fid,
                    "finding_type": _norm(hit.get("type")),
                    "finding_url": _norm(hit.get("url")),
                    "finding_method": _norm(hit.get("method")),
                    "confidence": _confidence_of(hit) if hit else "",
                    "turns": stat.get("turns", 0),
                    "tool_calls": stat.get("tool_calls", 0),
                    "skills_count": len(skill.get("skills", [])),
                }
            )

    # Per-finding counts (only findings that actually entered verification).
    verdict_counts = Counter(row["verdict"] for row in finding_rows)
    tool_counter: Counter = Counter()
    total_tool_calls = total_tool_errors = 0
    all_latencies: list[float] = []
    for row in finding_rows:
        tool_counter.update(
            {k: v for k, v in _parse_counts(row["tool_counts"]).items()}
        )
        total_tool_calls += row["tool_calls"]
        total_tool_errors += row["tool_errors"]
        all_latencies.extend(
            call["ms"] for call in row["_calls"] if isinstance(call.get("ms"), (int, float))
        )

    skill_counter: Counter = Counter()
    findings_with_skills = findings_without_skills = 0
    for row in finding_rows:
        ids = [s for s in row["skills"].split(";") if s]
        skill_counter.update(ids)
        if ids:
            findings_with_skills += 1
        else:
            findings_without_skills += 1

    tp, fp, fn, tn = (counts[k] for k in ("TP", "FP", "FN", "TN"))
    summary = {
        "run_id": run_id,
        "status": status,
        "error": error,
        "expected_total": len(cases),
        "vulnerable_total": sum(
            1 for c in cases if _norm(c.get("_expected")).lower() != "safe"
        ),
        "safe_total": sum(
            1 for c in cases if _norm(c.get("_expected")).lower() == "safe"
        ),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "accuracy": _ratio(tp + tn, tp + tn + fp + fn),
        "fn_rejected": fn_reasons.get("rejected", 0),
        "fn_inconclusive": fn_reasons.get("inconclusive", 0),
        "fn_not_verified": fn_reasons.get("not_verified", 0),
        "candidates_total": len(finding_rows),
        "confirmed": verdict_counts.get("confirmed", 0),
        "rejected": verdict_counts.get("rejected", 0),
        "inconclusive": verdict_counts.get("inconclusive", 0),
        "unverified": verdict_counts.get("not_verified", 0),
        "tool_calls_total": total_tool_calls,
        "tool_calls_per_finding": (
            round(total_tool_calls / len(finding_rows), 2) if finding_rows else None
        ),
        "tool_errors": total_tool_errors,
        "tool_error_rate": _ratio(total_tool_errors, total_tool_calls),
        "distinct_tools": len(tool_counter),
        "tool_usage": _counts_str(tool_counter),
        "avg_tool_ms": round(statistics.fmean(all_latencies), 1) if all_latencies else None,
        "p95_tool_ms": _p95(all_latencies),
        "findings_with_skills": findings_with_skills,
        "findings_without_skills": findings_without_skills,
        "skills_matched_total": sum(skill_counter.values()),
        "distinct_skills": len(skill_counter),
        "skill_usage": _counts_str(skill_counter),
        "exit_code": meta.get("exit_code"),
        "timed_out": bool(meta.get("timed_out")),
    }

    payload = {
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "per_case": case_rows,
        "per_finding": [
            {k: v for k, v in row.items() if k != "_calls"} for row in finding_rows
        ],
        "tool_calls": {
            row["finding_id"]: row["_calls"] for row in finding_rows if row["_calls"]
        },
    }
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "secondary_eval.json").write_text(
        json.dumps(payload, indent=2, default=str)
    )
    return summary, case_rows, finding_rows


def _parse_counts(value: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for part in (value or "").split(";"):
        if ":" not in part:
            continue
        name, _, count = part.partition(":")
        try:
            out[name] = int(count)
        except ValueError:
            continue
    return out


def pooled_metrics(
    summaries: list[dict],
    case_rows: list[dict] | None = None,
) -> dict:
    scored = [s for s in summaries if s["status"] == "ok"]
    totals = {k: sum(s[k] for s in scored) for k in ("tp", "fp", "fn", "tn")}
    tp, fp, fn, tn = (totals[k] for k in ("tp", "fp", "fn", "tn"))

    def _sum(key: str) -> int:
        return sum(s[key] for s in scored)

    def _mean(key: str) -> float | None:
        vals = [s[key] for s in scored if s[key] is not None]
        return round(statistics.fmean(vals), 4) if vals else None

    total_calls = _sum("tool_calls_total")
    total_errors = _sum("tool_errors")
    per_run = [
        {
            "run_id": s["run_id"],
            "precision": s["precision"],
            "recall": s["recall"],
            "accuracy": s["accuracy"],
            "tool_calls_total": s["tool_calls_total"],
            "tool_error_rate": s["tool_error_rate"],
        }
        for s in scored
    ]
    agreement = cross_run_agreement(
        [r for r in (case_rows or []) if r.get("run_id") in {s["run_id"] for s in scored}]
    )
    return {
        "runs_scored": len(scored),
        "runs_skipped": len(summaries) - len(scored),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "accuracy": _ratio(tp + tn, tp + tn + fp + fn),
        "precision_mean": _mean("precision"),
        "recall_mean": _mean("recall"),
        "accuracy_mean": _mean("accuracy"),
        "mean_case_agreement": (
            round(statistics.fmean(a["agreement"] for a in agreement), 4)
            if agreement else None
        ),
        "stable_cases": sum(1 for a in agreement if a["stable"]),
        "flaky_cases": sum(1 for a in agreement if not a["stable"]),
        "per_case_agreement": agreement,
        "tool_calls_total": total_calls,
        "tool_errors_total": total_errors,
        "tool_error_rate": _ratio(total_errors, total_calls),
        "avg_tool_ms_mean": _mean("avg_tool_ms"),
        "skills_matched_total": _sum("skills_matched_total"),
        "findings_with_skills": _sum("findings_with_skills"),
        "candidates_total": _sum("candidates_total"),
        "per_run": per_run,
    }


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
SUMMARY_FIELDS = [
    "run_id", "status", "error", "expected_total", "vulnerable_total",
    "safe_total", "tp", "fp", "fn", "tn", "precision", "recall", "accuracy",
    "fn_rejected", "fn_inconclusive", "fn_not_verified", "candidates_total",
    "confirmed", "rejected", "inconclusive", "unverified", "tool_calls_total",
    "tool_calls_per_finding", "tool_errors", "tool_error_rate", "distinct_tools",
    "tool_usage", "avg_tool_ms", "p95_tool_ms", "findings_with_skills",
    "findings_without_skills", "skills_matched_total", "distinct_skills",
    "skill_usage", "exit_code", "timed_out",
]

CASE_FIELDS = [
    "run_id", "case_id", "expected", "classification", "verdict",
    "candidate_present", "finding_id", "finding_type", "finding_url",
    "finding_method", "confidence", "turns", "tool_calls", "skills_count",
]

FINDING_FIELDS = [
    "run_id", "finding_id", "finding_type", "severity", "owasp_category", "url",
    "method", "status", "verdict", "confidence", "probe_evidence_count", "turns",
    "tool_calls", "tool_counts", "tool_errors", "avg_tool_ms", "skills_count",
    "skills", "candidate_url", "matched_case_id", "rationale",
]


def _write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: ("" if row.get(k) is None else row.get(k)) for k in fields})


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1%}"


def _print_report(summaries: list[dict], rows: list[dict], pooled: dict) -> None:
    for s in summaries:
        if s["status"] != "ok":
            print(f"  [SKIPPED] {s['run_id']}: {s['status']} — {s['error']}")
            continue
        print(
            f"  {s['run_id']}: TP={s['tp']} FP={s['fp']} FN={s['fn']} TN={s['tn']}  "
            f"precision={_pct(s['precision'])}  recall={_pct(s['recall'])}  "
            f"verdicts=c{s['confirmed']}/r{s['rejected']}/i{s['inconclusive']}/"
            f"u{s['unverified']}  tools={s['tool_calls_total']}  "
            f"skills={s['skills_matched_total']}"
        )

    print("\nPooled over scored runs:")
    print(
        f"  TP={pooled['tp']} FP={pooled['fp']} FN={pooled['fn']} TN={pooled['tn']}  "
        f"precision={_pct(pooled['precision'])}  recall={_pct(pooled['recall'])}  "
        f"accuracy={_pct(pooled['accuracy'])}  tool_calls={pooled['tool_calls_total']}  "
        f"tool_error_rate={_pct(pooled['tool_error_rate'])}  "
        f"skills={pooled['skills_matched_total']}"
    )
    if pooled.get("mean_case_agreement") is not None:
        print(
            f"  case agreement across runs: {_pct(pooled['mean_case_agreement'])}  "
            f"stable={pooled['stable_cases']}  flaky={pooled['flaky_cases']}"
        )
        for a in pooled["per_case_agreement"]:
            if not a["stable"]:
                print(
                    f"    [flaky] {a['case_id']} — {a['outcomes']} "
                    f"(agreement {a['agreement']:.0%})"
                )

    misses = [
        r for r in rows
        if r["classification"] in ("FN", "FP") and r["run_id"]
    ]
    if misses:
        print("\nVerifier disagreements:")
        for r in misses:
            detail = (
                f"{r['finding_type']} {r['finding_method']} {r['finding_url']} "
                f"(verdict={r['verdict']})".strip()
                if r["candidate_present"] else "no primary candidate reached the verifier"
            )
            print(f"  [{r['classification']}] {r['case_id']} ({r['expected']}) — {detail}")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def _run_dirs(only: set[str] | None) -> list[Path]:
    if not RESULTS_DIR.exists():
        return []
    dirs = [p for p in sorted(RESULTS_DIR.iterdir()) if p.is_dir() and p.name != "__pycache__"]
    if only:
        dirs = [p for p in dirs if p.name in only]
    return dirs


def main() -> int:
    parser = argparse.ArgumentParser(description="Secondary (verifier) agent evaluator")
    parser.add_argument("--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH)
    parser.add_argument("--cases", default="", help="comma-separated case ids to score")
    parser.add_argument("--run", default="", help="comma-separated run ids (default: all)")
    parser.add_argument("--include-destructive", action="store_true")
    args = parser.parse_args()

    only_cases = {c.strip() for c in args.cases.split(",") if c.strip()} or None
    only_runs = {r.strip() for r in args.run.split(",") if r.strip()} or None

    gt, cases = load_cases(args.ground_truth, only_cases, args.include_destructive)
    if not cases:
        print("[error] no benchmark cases resolved", file=sys.stderr)
        return 2

    run_dirs = _run_dirs(only_runs)
    if not run_dirs:
        print("[error] no run dirs under benchmark/results", file=sys.stderr)
        return 2

    literal_routes = load_literal_routes((gt.get("base_url") or "").rstrip("/"))

    print(f"Secondary-agent evaluation — {len(cases)} case(s), {len(run_dirs)} run(s)\n")
    summaries: list[dict] = []
    case_rows: list[dict] = []
    finding_rows: list[dict] = []
    for run_dir in run_dirs:
        summary, run_cases, run_findings = evaluate_run(
            run_dir.name, cases, run_dir, resolve_literal_routes(run_dir, literal_routes)
        )
        summaries.append(summary)
        case_rows.extend(run_cases)
        finding_rows.extend(run_findings)

    pooled = pooled_metrics(summaries, case_rows)
    _print_report(summaries, case_rows, pooled)

    _write_csv(RESULTS_DIR / "secondary_summary.csv", summaries, SUMMARY_FIELDS)
    _write_csv(RESULTS_DIR / "secondary_results.csv", case_rows, CASE_FIELDS)
    _write_csv(RESULTS_DIR / "secondary_findings.csv", finding_rows, FINDING_FIELDS)
    metrics = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "pooled": pooled,
        "runs": summaries,
    }
    (RESULTS_DIR / "secondary_metrics.json").write_text(json.dumps(metrics, indent=2))

    print(f"\nWrote {RESULTS_DIR / 'secondary_summary.csv'}")
    print(f"Wrote {RESULTS_DIR / 'secondary_results.csv'}")
    print(f"Wrote {RESULTS_DIR / 'secondary_findings.csv'}")
    print(f"Wrote {RESULTS_DIR / 'secondary_metrics.json'}")

    return 0 if pooled["runs_scored"] else 1


if __name__ == "__main__":
    sys.exit(main())
