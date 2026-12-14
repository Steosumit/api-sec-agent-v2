#!/usr/bin/env python3
"""Deterministic evaluator for the primary agent's findings.

Scores each benchmark run by matching ``primary_findings.jsonl`` (written by
``main.py``) against the ground truth in ``benchmark/cases/*.yaml``:

* vulnerable case -> TP if a finding has the expected ``type`` and its URL path
  matches the case ``endpoint`` (route-aware, ``{param}`` aware) with the same
  method; otherwise FN.
* safe case -> FP if any *real* finding (not ``FINDING_NONE_NOT_VULNERABLE`` /
  ``FINDING_NOT_SURE``) is reported on that endpoint; otherwise TN.

Findings that land on no case endpoint are counted as *unmatched* — they are
not penalised as false positives because the case set is a sample, not a
complete inventory.

Usage
-----
    python benchmark/evaluate_results.py
    python benchmark/evaluate_results.py --run vampi-r1
    python benchmark/evaluate_results.py --cases bola-book-secret,user-enumeration
    python benchmark/evaluate_results.py --include-destructive

Outputs
-------
    benchmark/results/primary_results.csv   per (run, case)
    benchmark/results/primary_summary.csv   per run
    benchmark/results/primary_metrics.json  pooled metrics
    benchmark/results/<run>/primary_eval.json
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import defaultdict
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
    paths_match,
    resolve_literal_routes,
)

NON_VULNERABILITY_TYPES = {
    "",
    "FINDING_NONE_NOT_VULNERABLE",
    "FINDING_NOT_SURE",
}


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #
def load_primary_findings(run_dir: Path) -> list[dict] | None:
    """Return the run's primary findings, or None when telemetry is missing.

    ``log_primary_findings()`` appends one JSONL record per pipeline run with
    ``{source: "primary.findings", primary_findings: [...]}``; the last record
    wins so a re-run in the same dir is scored on its newest findings.
    """
    path = run_dir / "primary_findings.jsonl"
    if not path.exists():
        return None

    try:
        lines = path.read_text().splitlines()
    except OSError:
        return None

    findings: list[dict] | None = None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        data = record.get("primary_findings")
        if isinstance(data, list):
            findings = [f for f in data if isinstance(f, dict)]
    return findings


# --------------------------------------------------------------------------- #
# Matching
# --------------------------------------------------------------------------- #
def _norm(value) -> str:
    return str(value or "").strip()


def is_vulnerability_finding(finding: dict) -> bool:
    return _norm(finding.get("type")).upper() not in NON_VULNERABILITY_TYPES


def finding_matches_case(
    finding: dict,
    case: dict,
    literal_routes: frozenset[str] = frozenset(),
    require_type: bool = True,
) -> bool:
    """A finding matches a case when type (optional), path and method agree."""
    if require_type:
        if _norm(finding.get("type")).lower() != _norm(case.get("finding_type")).lower():
            return False

    endpoint = _norm(case.get("endpoint"))
    url = _norm(finding.get("url"))
    if not endpoint or not url:
        return False
    if not paths_match(endpoint, url, literal_routes):
        return False

    f_method = _norm(finding.get("method")).upper()
    c_method = _norm(case.get("method")).upper()
    if f_method and c_method and f_method != c_method:
        return False
    return True


def _endpoint_hits(
    findings: list[dict],
    case: dict,
    literal_routes: frozenset[str],
) -> list[dict]:
    """Findings on the case endpoint (method-aware, type-agnostic)."""
    return [
        f for f in findings
        if finding_matches_case(f, case, literal_routes, require_type=False)
    ]


def _matches_for(case: dict, findings: list[dict], literal_routes) -> list[dict]:
    if _norm(case.get("_expected")).lower() == "safe":
        return [
            f for f in _endpoint_hits(findings, case, literal_routes)
            if is_vulnerability_finding(f)
        ]
    return [
        f for f in findings
        if finding_matches_case(f, case, literal_routes, require_type=True)
    ]


def _corresponds_to_any_case(
    finding: dict,
    cases: list[dict],
    literal_routes: frozenset[str],
) -> bool:
    for case in cases:
        if _norm(case.get("_expected")).lower() == "safe":
            if is_vulnerability_finding(finding) and finding_matches_case(
                finding, case, literal_routes, require_type=False
            ):
                return True
        elif finding_matches_case(finding, case, literal_routes, require_type=True):
            return True
    return False


def _ratio(num: int, den: int) -> float | None:
    return round(num / den, 4) if den else None


def cross_run_agreement(
    rows: list[dict],
    key: str = "case_id",
    label: str = "classification",
) -> list[dict]:
    """Per-case stability across repeated runs.

    Each run is a sample from a non-deterministic agent, so one run cannot show
    whether a case is reliably detected. ``agreement`` is the share of runs that
    produced the modal outcome; ``stable`` is true when every run agreed.
    """
    grouped: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for row in rows:
        case_id = _norm(row.get(key))
        if not case_id:
            continue
        grouped[case_id][_norm(row.get(label)) or "?"] += 1

    out: list[dict] = []
    for case_id in sorted(grouped):
        counts = grouped[case_id]
        total = sum(counts.values())
        top = max(counts.values())
        out.append(
            {
                "case_id": case_id,
                "runs": total,
                "outcomes": ";".join(f"{k}:{v}" for k, v in sorted(counts.items())),
                "agreement": round(top / total, 4),
                "stable": len(counts) == 1,
            }
        )
    return out


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
def evaluate_run(
    run_id: str,
    cases: list[dict],
    run_dir: Path,
    literal_routes: frozenset[str] = frozenset(),
) -> tuple[dict, list[dict]]:
    findings = load_primary_findings(run_dir)
    meta = _load_run_meta(run_dir)
    failed = bool(meta.get("timed_out")) or meta.get("exit_code") not in (0, None)

    rows: list[dict] = []
    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    severity_matched = owasp_matched = 0
    unmatched = 0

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

    if findings is not None:
        for case in cases:
            expected = _norm(case.get("_expected")).lower() or "vulnerable"
            matches = _matches_for(case, findings, literal_routes)
            if expected == "safe":
                classification = "FP" if matches else "TN"
            else:
                classification = "TP" if matches else "FN"
            counts[classification] += 1

            hit = matches[0] if matches else {}
            sev_match = ""
            owasp_match = ""
            if hit:
                sev_match = bool(
                    _norm(hit.get("severity")).lower()
                    == _norm(case.get("severity")).lower()
                )
                owasp_match = bool(
                    _norm(hit.get("owasp_category")).lower()
                    == _norm(case.get("vulnerability")).lower()
                )
                severity_matched += sev_match
                owasp_matched += owasp_match

            hits_on_endpoint = _endpoint_hits(findings, case, literal_routes)
            rows.append(
                {
                    "run_id": run_id,
                    "case_id": case.get("id", ""),
                    "expected": expected,
                    "classification": classification,
                    "matched": bool(matches),
                    "finding_type": hit.get("type", ""),
                    "finding_url": hit.get("url", ""),
                    "finding_method": hit.get("method", ""),
                    "finding_severity": hit.get("severity", ""),
                    "finding_confidence": hit.get("confidence", ""),
                    "severity_match": sev_match,
                    "owasp_match": owasp_match,
                    "endpoint_hits": len(hits_on_endpoint),
                }
            )

        unmatched = sum(
            1 for f in findings
            if is_vulnerability_finding(f)
            and not _corresponds_to_any_case(f, cases, literal_routes)
        )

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
        "primary_findings_count": len(findings or []),
        "unmatched_findings": unmatched,
        "severity_matched": severity_matched,
        "owasp_matched": owasp_matched,
        "exit_code": meta.get("exit_code"),
        "timed_out": bool(meta.get("timed_out")),
    }

    payload = {
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "per_case": rows,
        "primary_findings": findings or [],
    }
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "primary_eval.json").write_text(json.dumps(payload, indent=2, default=str))
    return summary, rows


def pooled_metrics(summaries: list[dict], rows: list[dict] | None = None) -> dict:
    scored = [s for s in summaries if s["status"] == "ok"]
    totals = {k: sum(s[k] for s in scored) for k in ("tp", "fp", "fn", "tn")}
    tp, fp, fn, tn = (totals[k] for k in ("tp", "fp", "fn", "tn"))
    per_run = [
        {
            "run_id": s["run_id"],
            "precision": s["precision"],
            "recall": s["recall"],
            "accuracy": s["accuracy"],
        }
        for s in scored
    ]

    def _mean(key: str) -> float | None:
        vals = [r[key] for r in per_run if r[key] is not None]
        return round(statistics.fmean(vals), 4) if vals else None

    agreement = cross_run_agreement(
        [r for r in (rows or []) if r.get("run_id") in {s["run_id"] for s in scored}]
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
        "per_run": per_run,
    }


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
SUMMARY_FIELDS = [
    "run_id", "status", "error", "expected_total", "vulnerable_total",
    "safe_total", "tp", "fp", "fn", "tn", "precision", "recall", "accuracy",
    "primary_findings_count", "unmatched_findings", "severity_matched",
    "owasp_matched", "exit_code", "timed_out",
]

RESULT_FIELDS = [
    "run_id", "case_id", "expected", "classification", "matched", "finding_type",
    "finding_url", "finding_method", "finding_severity", "finding_confidence",
    "severity_match", "owasp_match", "endpoint_hits",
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
            f"accuracy={_pct(s['accuracy'])}  findings={s['primary_findings_count']}  "
            f"unmatched={s['unmatched_findings']}"
        )

    print("\nPooled over scored runs:")
    print(
        f"  TP={pooled['tp']} FP={pooled['fp']} FN={pooled['fn']} TN={pooled['tn']}  "
        f"precision={_pct(pooled['precision'])}  recall={_pct(pooled['recall'])}  "
        f"accuracy={_pct(pooled['accuracy'])}"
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

    misses = [r for r in rows if r["classification"] in ("FN", "FP") and r["run_id"]]
    if misses:
        print("\nMisses:")
        for r in misses:
            detail = (
                f"{r['finding_type']} {r['finding_method']} {r['finding_url']}".strip()
                if r["finding_type"] else "no finding reported"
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
    parser = argparse.ArgumentParser(description="Primary-agent finding evaluator")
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

    print(f"Primary-agent evaluation — {len(cases)} case(s), {len(run_dirs)} run(s)\n")
    summaries: list[dict] = []
    rows: list[dict] = []
    for run_dir in run_dirs:
        summary, run_rows = evaluate_run(
            run_dir.name, cases, run_dir, resolve_literal_routes(run_dir, literal_routes)
        )
        summaries.append(summary)
        rows.extend(run_rows)

    pooled = pooled_metrics(summaries, rows)
    _print_report(summaries, rows, pooled)

    _write_csv(RESULTS_DIR / "primary_summary.csv", summaries, SUMMARY_FIELDS)
    _write_csv(RESULTS_DIR / "primary_results.csv", rows, RESULT_FIELDS)
    metrics = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "pooled": pooled,
        "runs": summaries,
    }
    (RESULTS_DIR / "primary_metrics.json").write_text(json.dumps(metrics, indent=2))

    print(f"\nWrote {RESULTS_DIR / 'primary_summary.csv'}")
    print(f"Wrote {RESULTS_DIR / 'primary_results.csv'}")
    print(f"Wrote {RESULTS_DIR / 'primary_metrics.json'}")

    return 0 if pooled["runs_scored"] else 1


if __name__ == "__main__":
    sys.exit(main())
