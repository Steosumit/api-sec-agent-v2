"""Tests for the deterministic primary-agent finding evaluator."""

import json

from benchmark.evaluate_results import (
    evaluate_run,
    finding_matches_case,
    is_vulnerability_finding,
    pooled_metrics,
)

VULN_CASE = {
    "id": "bola-book-secret",
    "endpoint": "/books/v1/victim-book",
    "method": "GET",
    "finding_type": "broken_object_level_authorization",
    "vulnerability": "API1:2023 - Broken Object Level Authorization",
    "severity": "high",
    "_expected": "vulnerable",
}

SAFE_CASE = {
    "id": "neg-nonadmin-delete-user",
    "endpoint": "/users/v1/name1",
    "method": "DELETE",
    "finding_type": "FINDING_NONE_NOT_VULNERABLE",
    "vulnerability": "none",
    "severity": "info",
    "_expected": "safe",
}


def _finding(**kw):
    base = {
        "type": "broken_object_level_authorization",
        "url": "http://localhost:5000/books/v1/victim-book",
        "method": "GET",
        "severity": "high",
        "owasp_category": "API1:2023 - Broken Object Level Authorization",
        "confidence": 0.8,
    }
    base.update(kw)
    return base


def _write_run(run_dir, findings, meta=None):
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "primary_findings.jsonl").write_text(
        json.dumps({"source": "primary.findings", "primary_findings": findings}) + "\n"
    )
    (run_dir / "run_meta.json").write_text(
        json.dumps(meta or {"exit_code": 0, "timed_out": False})
    )


# ---- matching -------------------------------------------------------------- #
def test_type_and_path_match_is_required():
    assert finding_matches_case(_finding(), VULN_CASE)
    assert not finding_matches_case(_finding(type="injection"), VULN_CASE)
    assert not finding_matches_case(
        _finding(url="http://localhost:5000/books/v1/other-book"), VULN_CASE
    )


def test_method_must_agree_when_both_present():
    assert not finding_matches_case(_finding(method="POST"), VULN_CASE)
    # missing method falls back to path+type only
    assert finding_matches_case(_finding(method=""), VULN_CASE)


def test_route_templates_match_concrete_paths():
    assert finding_matches_case(
        _finding(url="http://localhost:5000/books/v1/{book_title}"), VULN_CASE
    )


def test_none_types_are_not_vulnerabilities():
    assert not is_vulnerability_finding({"type": "FINDING_NONE_NOT_VULNERABLE"})
    assert not is_vulnerability_finding({"type": "FINDING_NOT_SURE"})
    assert not is_vulnerability_finding({})
    assert is_vulnerability_finding({"type": "injection"})


# ---- telemetry writer ------------------------------------------------------ #
def test_log_primary_findings_writes_telemetry_record(tmp_path):
    from src.api_sec_agent.telemetry import log_primary_findings

    path = tmp_path / "primary_findings.jsonl"
    log_primary_findings([_finding()], path=str(path))

    record = json.loads(path.read_text().strip())
    assert record["source"] == "primary.findings"
    assert record["count"] == 1
    assert record["primary_findings"][0]["type"] == "broken_object_level_authorization"


# ---- per-run scoring ------------------------------------------------------- #
def test_true_positive(tmp_path):
    _write_run(tmp_path, [_finding()])
    summary, rows = evaluate_run("r1", [VULN_CASE], tmp_path)

    assert rows[0]["classification"] == "TP"
    assert summary["tp"] == 1 and summary["status"] == "ok"
    assert summary["precision"] == 1.0 and summary["recall"] == 1.0
    assert summary["severity_matched"] == 1 and summary["owasp_matched"] == 1


def test_false_negative_when_type_differs(tmp_path):
    _write_run(tmp_path, [_finding(type="injection")])
    summary, rows = evaluate_run("r1", [VULN_CASE], tmp_path)

    assert rows[0]["classification"] == "FN"
    assert summary["fn"] == 1 and summary["recall"] == 0.0


def test_safe_case_true_negative_and_false_positive(tmp_path):
    _write_run(tmp_path, [])
    summary, _ = evaluate_run("r1", [SAFE_CASE], tmp_path)
    assert summary["tn"] == 1 and summary["fp"] == 0

    _write_run(tmp_path, [_finding(type="broken_object_level_authorization")])
    summary, _ = evaluate_run("r2", [SAFE_CASE], tmp_path)
    # a finding on the safe endpoint with the wrong URL path, method mismatch -> TN
    assert summary["tn"] == 1

    _write_run(
        tmp_path,
        [_finding(url="http://localhost:5000/users/v1/name1", method="DELETE", type="broken_function_level_authorization")],
    )
    summary, rows = evaluate_run("r3", [SAFE_CASE], tmp_path)
    assert rows[0]["classification"] == "FP"
    assert summary["fp"] == 1


def test_unmatched_findings_are_not_false_positives(tmp_path):
    _write_run(tmp_path, [_finding(url="http://localhost:5000/some/other/endpoint")])
    summary, _ = evaluate_run("r1", [VULN_CASE], tmp_path)

    assert summary["fp"] == 0
    assert summary["unmatched_findings"] == 1


def test_missing_findings_file_is_skipped_not_zero(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "run_meta.json").write_text(json.dumps({"exit_code": 0, "timed_out": False}))
    summary, rows = evaluate_run("r1", [VULN_CASE], tmp_path)

    assert summary["status"] == "missing_telemetry"
    assert rows == []
    assert pooled_metrics([summary])["runs_scored"] == 0


def test_failed_run_still_scored_when_findings_exist(tmp_path):
    _write_run(tmp_path, [_finding()], meta={"exit_code": 1, "timed_out": False})
    summary, _ = evaluate_run("r1", [VULN_CASE], tmp_path)

    assert summary["status"] == "failed"
    assert summary["tp"] == 1
    assert pooled_metrics([summary])["runs_scored"] == 0


def test_pooled_metrics_sum_across_runs(tmp_path):
    _write_run(tmp_path / "a", [_finding()])
    _write_run(tmp_path / "b", [])
    sa, ra = evaluate_run("a", [VULN_CASE, SAFE_CASE], tmp_path / "a")
    sb, rb = evaluate_run("b", [VULN_CASE, SAFE_CASE], tmp_path / "b")

    pooled = pooled_metrics([sa, sb], ra + rb)
    assert pooled["runs_scored"] == 2
    assert pooled["tp"] == 1 and pooled["fn"] == 1
    assert pooled["precision"] == 1.0 and pooled["recall"] == 0.5
    # VULN_CASE disagreed (TP vs FN -> 0.5), SAFE_CASE agreed (TN vs TN -> 1.0)
    assert pooled["stable_cases"] == 1
    assert pooled["flaky_cases"] == 1
    assert pooled["mean_case_agreement"] == 0.75
    by_case = {a["case_id"]: a for a in pooled["per_case_agreement"]}
    assert by_case[VULN_CASE["id"]]["outcomes"] == "FN:1;TP:1"
    assert by_case[SAFE_CASE["id"]]["stable"] is True


def test_resolve_literal_routes_prefers_cached_meta(tmp_path):
    from run_benchmark import resolve_literal_routes

    cached_dir = tmp_path / "cached"
    cached_dir.mkdir()
    (cached_dir / "run_meta.json").write_text(
        json.dumps({"literal_routes": ["/users/v1/_debug", "/books/v1"]})
    )
    assert resolve_literal_routes(cached_dir, frozenset(["/other"])) == frozenset(
        ["/users/v1/_debug", "/books/v1"]
    )

    uncached_dir = tmp_path / "uncached"
    uncached_dir.mkdir()
    (uncached_dir / "run_meta.json").write_text(json.dumps({"exit_code": 0}))
    assert resolve_literal_routes(uncached_dir, frozenset(["/other"])) == frozenset(["/other"])
