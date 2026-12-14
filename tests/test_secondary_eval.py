"""Tests for the secondary (verifier) benchmark evaluator."""

import json
import sys
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent.parent / "benchmark"
sys.path.insert(0, str(BENCH_DIR))

from evaluate_secondary import (  # noqa: E402
    _verdict_of,
    evaluate_run,
    skills_by_finding,
    tool_stats_by_finding,
)


def _finding(fid: str, ftype: str, url: str, verdict: str | None = "confirmed", **extra) -> dict:
    finding = {
        "id": fid,
        "type": ftype,
        "severity": "high",
        "owasp_category": "",
        "url": url,
        "method": extra.pop("method", "GET"),
        "status": {"confirmed": "verified", "rejected": "false_positive"}.get(
            verdict or "", "needs_review"
        ),
        "confidence": 0.7,
        **extra,
    }
    if verdict is not None:
        finding["verification"] = {
            "verified": verdict == "confirmed",
            "verdict": verdict,
            "confidence": 0.7,
            "rationale": "probe reproduced the issue",
            "probe_evidence": ["200 OK with victim secret"],
        }
    return finding


def _write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")


def _run_dir(tmp_path: Path, findings: list[dict], loop=None, skills=None) -> Path:
    run_dir = tmp_path / "vampi-r1"
    run_dir.mkdir()
    (run_dir / "primary_findings.jsonl").write_text(
        json.dumps({"source": "primary.findings", "primary_findings": findings}) + "\n"
    )
    _write_jsonl(run_dir / "verify_loop_telemetry.jsonl", loop or [])
    _write_jsonl(run_dir / "skill_matches.jsonl", skills or [])
    return run_dir


# --- telemetry aggregation ------------------------------------------------- #
def test_tool_stats_pairs_calls_with_observations():
    records = [
        {"phase": "tool_call", "finding_id": "f1", "tool": "http_request", "turn": 1},
        {"phase": "observe", "finding_id": "f1", "ms": 120, "status": 200, "error": False},
        {"phase": "tool_call", "finding_id": "f1", "tool": "submit_verdict", "turn": 2},
        {"phase": "observe", "finding_id": "f1", "ms": 30, "status": 500, "error": True},
    ]
    stats = tool_stats_by_finding(records)
    assert stats["f1"]["tool_calls"] == 2
    assert stats["f1"]["tool_counts"] == {"http_request": 1, "submit_verdict": 1}
    assert stats["f1"]["tool_errors"] == 1
    assert stats["f1"]["latencies"] == [120, 30]
    assert stats["f1"]["turns"] == 2


def test_tool_stats_counts_unobserved_calls_as_errors():
    stats = tool_stats_by_finding([
        {"phase": "tool_call", "finding_id": "f1", "tool": "http_request", "turn": 1},
    ])
    assert stats["f1"]["tool_calls"] == 1
    assert stats["f1"]["unobserved"] == 1
    assert stats["f1"]["tool_errors"] == 1


def test_skills_by_finding_dedupes_by_skill_id():
    records = [
        {"finding_id": "f1", "candidate_url": "http://x/a",
         "skills": [{"id": "a", "name": "A", "trigger": "t"}]},
        {"finding_id": "f1", "skills": [{"id": "a", "name": "A", "trigger": "t"}]},
    ]
    skills = skills_by_finding(records)
    assert len(skills["f1"]["skills"]) == 1
    assert skills["f1"]["candidate_url"] == "http://x/a"


def test_verdict_falls_back_to_status():
    assert _verdict_of({"status": "verified"}) == "confirmed"
    assert _verdict_of({"status": "false_positive"}) == "rejected"
    assert _verdict_of({"status": "needs_review"}) == "inconclusive"
    assert _verdict_of({}) == "not_verified"


# --- end-to-end scoring ---------------------------------------------------- #
def test_evaluate_run_maps_verdicts_to_confusion_matrix(tmp_path):
    findings = [
        _finding("f1", "broken_object_level_authorization",
                 "http://localhost/books/v1/victim-book", "confirmed"),
        _finding("f2", "broken_authentication",
                 "http://localhost/users/v1/name1", "rejected"),
        _finding("f3", "broken_function_level_authorization",
                 "http://localhost/users/v1/name1", "confirmed"),
    ]
    loop = [
        {"phase": "tool_call", "finding_id": "f1", "tool": "http_request", "turn": 1},
        {"phase": "observe", "finding_id": "f1", "ms": 120, "status": 200, "error": False},
        {"phase": "tool_call", "finding_id": "f1", "tool": "submit_verdict", "turn": 2},
        {"phase": "observe", "finding_id": "f1", "ms": 30, "status": None, "error": False},
        {"phase": "tool_call", "finding_id": "f2", "tool": "http_request", "turn": 1},
        {"phase": "observe", "finding_id": "f2", "ms": 50, "status": 403, "error": True},
    ]
    skills = [
        {"finding_id": "f1", "candidate_url": "http://localhost/books/v1/victim-book",
         "skills": [{"id": "bola-probe", "name": "BOLA probe", "trigger": "type"}]},
    ]
    run_dir = _run_dir(tmp_path, findings, loop, skills)

    cases = [
        {"id": "bola", "endpoint": "/books/v1/victim-book", "method": "GET",
         "finding_type": "broken_object_level_authorization", "_expected": "vulnerable"},
        {"id": "auth", "endpoint": "/users/v1/name1", "method": "GET",
         "finding_type": "broken_authentication", "_expected": "vulnerable"},
        {"id": "neg", "endpoint": "/users/v1/name2", "method": "GET",
         "finding_type": "FINDING_NONE_NOT_VULNERABLE", "_expected": "safe"},
    ]

    summary, case_rows, finding_rows = evaluate_run("vampi-r1", cases, run_dir)

    by_case = {row["case_id"]: row for row in case_rows}
    assert by_case["bola"]["classification"] == "TP"
    assert by_case["bola"]["verdict"] == "confirmed"
    assert by_case["auth"]["classification"] == "FN"
    assert by_case["auth"]["verdict"] == "rejected"
    assert by_case["neg"]["classification"] == "TN"

    assert (summary["tp"], summary["fp"], summary["fn"], summary["tn"]) == (1, 0, 1, 1)
    assert summary["fn_rejected"] == 1
    assert summary["precision"] == 1.0
    assert summary["recall"] == 0.5
    assert summary["tool_calls_total"] == 3
    assert summary["tool_errors"] == 1
    assert summary["distinct_tools"] == 2
    assert summary["avg_tool_ms"] == 66.7
    assert summary["findings_with_skills"] == 1
    assert summary["distinct_skills"] == 1
    assert summary["skills_matched_total"] == 1

    assert len(finding_rows) == 3
    assert (run_dir / "secondary_eval.json").exists()


def test_safe_case_confirmed_on_endpoint_is_false_positive(tmp_path):
    findings = [
        _finding("f1", "broken_function_level_authorization",
                 "http://localhost/users/v1/name1", "confirmed", method="DELETE"),
    ]
    run_dir = _run_dir(tmp_path, findings)
    cases = [
        {"id": "neg", "endpoint": "/users/v1/name1", "method": "DELETE",
         "finding_type": "FINDING_NONE_NOT_VULNERABLE", "_expected": "safe"},
    ]
    summary, case_rows, _ = evaluate_run("vampi-r1", cases, run_dir, frozenset())
    assert case_rows[0]["classification"] == "FP"
    assert summary["fp"] == 1


def test_missing_primary_findings_is_not_scored_as_zero(tmp_path):
    run_dir = tmp_path / "vampi-r1"
    run_dir.mkdir()
    cases = [
        {"id": "bola", "endpoint": "/books/v1/victim-book", "method": "GET",
         "finding_type": "broken_object_level_authorization", "_expected": "vulnerable"},
    ]
    summary, case_rows, finding_rows = evaluate_run("vampi-r1", cases, run_dir)
    assert summary["status"] == "missing_telemetry"
    assert summary["candidates_total"] == 0
    assert case_rows == []
    assert finding_rows == []


def test_secondary_pooled_metrics_reports_case_agreement():
    from evaluate_secondary import pooled_metrics

    summaries = [
        {"run_id": "r1", "status": "ok", "tp": 1, "fp": 0, "fn": 0, "tn": 0,
         "precision": 1.0, "recall": 1.0, "accuracy": 1.0,
         "tool_calls_total": 2, "tool_errors": 0, "tool_error_rate": 0.0,
         "avg_tool_ms": 10.0, "skills_matched_total": 1,
         "findings_with_skills": 1, "candidates_total": 1},
        {"run_id": "r2", "status": "ok", "tp": 0, "fp": 0, "fn": 1, "tn": 0,
         "precision": None, "recall": 0.0, "accuracy": 0.0,
         "tool_calls_total": 2, "tool_errors": 0, "tool_error_rate": 0.0,
         "avg_tool_ms": 12.0, "skills_matched_total": 1,
         "findings_with_skills": 1, "candidates_total": 1},
    ]
    case_rows = [
        {"run_id": "r1", "case_id": "bola", "classification": "TP"},
        {"run_id": "r2", "case_id": "bola", "classification": "FN"},
    ]
    pooled = pooled_metrics(summaries, case_rows)
    assert pooled["stable_cases"] == 0
    assert pooled["flaky_cases"] == 1
    assert pooled["mean_case_agreement"] == 0.5
