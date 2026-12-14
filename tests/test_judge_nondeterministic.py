"""Tests for the LLM-judge input builder, validator and aggregators."""

import json
import sys
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent.parent / "benchmark"
sys.path.insert(0, str(BENCH_DIR))

from judge_nondeterministic import (  # noqa: E402
    _consistency,
    _input_hash,
    _secondary_extras,
    _summarize,
    build_records,
    extract_json,
    normalize_judgement,
)


def _finding(fid: str, verdict: str | None = "confirmed", **extra) -> dict:
    finding = {
        "id": fid,
        "type": "broken_object_level_authorization",
        "severity": "high",
        "owasp_category": "API1:2023 - Broken Object Level Authorization",
        "url": "http://localhost/books/v1/victim-book",
        "method": "GET",
        "status": (
            "verified" if verdict == "confirmed"
            else "needs_review" if verdict
            else "candidate"
        ),
        "confidence": 0.7,
        "description": "another user's book is readable",
        "evidence": "200 with victim secret",
        **extra,
    }
    if verdict is not None:
        finding["verification"] = {
            "verified": verdict == "confirmed",
            "verdict": verdict,
            "confidence": 0.7,
            "rationale": "replayed the request and saw the secret",
            "probe_evidence": ["GET /books/v1/victim-book -> 200"],
        }
    return finding


def _write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")


def _case(**overrides) -> dict:
    case = {
        "id": "bola-book-secret",
        "endpoint": "/books/v1/victim-book",
        "method": "GET",
        "vulnerability": "API1:2023 - Broken Object Level Authorization",
        "finding_type": "broken_object_level_authorization",
        "severity": "high",
        "expected_result": "vulnerable",
        "evidence_required": ["HTTP 200", "body contains victim secret"],
        "disconfirming_evidence": ["HTTP 401 or 403"],
        "_expected": "vulnerable",
    }
    case.update(overrides)
    return case


def _run_dir(tmp_path: Path, findings: list[dict], loop=None) -> Path:
    run_dir = tmp_path / "vampi-r1"
    run_dir.mkdir()
    (run_dir / "primary_findings.jsonl").write_text(
        json.dumps({"source": "primary.findings", "primary_findings": findings}) + "\n"
    )
    _write_jsonl(run_dir / "verify_loop_telemetry.jsonl", loop or [])
    _write_jsonl(run_dir / "skill_matches.jsonl", [])
    return run_dir


# --- response validation --------------------------------------------------- #
def test_normalize_judgement_accepts_clean_and_fenced_json():
    raw = json.dumps({
        "label": "supported",
        "confidence": 8,
        "evidence_quality": 9,
        "reasoning_completeness": 7,
        "ground_truth_alignment": 9,
        "missing_evidence": [],
        "contradictions": [],
    })
    parsed, error = normalize_judgement(raw)
    assert error == ""
    assert parsed["label"] == "supported"
    assert parsed["evidence_quality"] == 9

    parsed, error = normalize_judgement("```json\n" + raw + "\n```")
    assert error == "" and parsed["label"] == "supported"


def test_normalize_judgement_clamps_and_validates():
    raw = json.dumps({
        "label": "unclear",
        "confidence": 42,
        "evidence_quality": -3,
        "reasoning_completeness": 5,
        "ground_truth_alignment": 5,
        "missing_evidence": ["no response body"],
        "contradictions": [],
    })
    parsed, error = normalize_judgement(raw)
    assert error == ""
    assert parsed["confidence"] == 10.0
    assert parsed["evidence_quality"] == 0.0

    bad_label, error = normalize_judgement(json.dumps({**json.loads(raw), "label": "maybe"}))
    assert bad_label == {} and "label" in error

    missing_score, error = normalize_judgement(json.dumps({"label": "supported"}))
    assert missing_score == {} and "confidence" in error


def test_extract_json_rejects_prose_without_object():
    try:
        extract_json("the finding looks fine")
    except ValueError as exc:
        assert "no JSON object" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")


# --- input construction ---------------------------------------------------- #
def test_build_records_primary_and_secondary(tmp_path):
    finding = _finding("f1")
    loop = [
        {"phase": "tool_call", "finding_id": "f1", "tool": "http_request", "turn": 1,
         "args": {"method": "GET", "url": "http://localhost/books/v1/victim-book"}},
        {"phase": "observe", "finding_id": "f1", "ms": 120, "status": 200,
         "error": False, "observation": "status=200 body=secret"},
    ]
    run_dir = _run_dir(tmp_path, [finding], loop)

    records, skip = build_records(
        "vampi-r1", [_case()], run_dir, frozenset()
    )
    assert {r["role"] for r in records} == {"primary", "secondary"}
    assert skip["status"] == "ok"
    assert skip["judged_primary"] == 1
    assert skip["judged_secondary"] == 1

    secondary = next(r for r in records if r["role"] == "secondary")
    verifier = secondary["payload"]["verifier"]
    assert verifier["verdict"] == "confirmed"
    assert verifier["tool_calls"][0]["args"]["url"].endswith("/books/v1/victim-book")
    assert verifier["tool_calls"][0]["observation"] == "status=200 body=secret"
    assert secondary["payload"]["case"]["evidence_required"]
    assert secondary["payload"]["ground_truth_expected_result"] == "vulnerable"


def test_build_records_skips_secondary_without_verdict(tmp_path):
    run_dir = _run_dir(tmp_path, [_finding("f1", verdict=None)])
    records, _ = build_records("vampi-r1", [_case()], run_dir, frozenset())
    assert [r["role"] for r in records] == ["primary"]


def test_primary_deterministic_outcome_ignores_verifier_verdict(tmp_path):
    """The primary metric asks only whether a finding matched, so a verifier
    rejection must not turn a primary TP into an FN (and a safe-case finding is
    an FP whether or not the verifier confirmed it)."""
    run_dir = _run_dir(
        tmp_path,
        [
            _finding("f1", verdict="rejected"),
            _finding("f2", verdict="rejected", url="http://localhost/users/v1/name1",
                     method="DELETE", type="broken_function_level_authorization"),
        ],
    )
    cases = [
        _case(),
        _case(id="neg-nonadmin-delete-user", endpoint="/users/v1/name1",
              method="DELETE", expected_result="safe", _expected="safe",
              vulnerability="none", finding_type="FINDING_NONE_NOT_VULNERABLE"),
    ]
    records, _ = build_records("vampi-r1", cases, run_dir, frozenset())
    by_case = {r["case_id"]: r for r in records if r["role"] == "primary"}
    assert by_case["bola-book-secret"]["payload"]["deterministic_outcome"] == "TP"
    assert by_case["neg-nonadmin-delete-user"]["payload"]["deterministic_outcome"] == "FP"


def test_build_records_missing_telemetry(tmp_path):
    run_dir = tmp_path / "vampi-r1"
    run_dir.mkdir()
    records, skip = build_records("vampi-r1", [_case()], run_dir, frozenset())
    assert records == []
    assert skip["status"] == "missing_telemetry"


# --- aggregation ----------------------------------------------------------- #
def _result(role: str, label: str, verdict: str = "confirmed", expected: str = "vulnerable",
            evidence=8.0, reasoning=6.0, alignment=9.0, missing=0) -> dict:
    return {
        "role": role,
        "run_id": "vampi-r1",
        "case_id": "c",
        "finding_id": "f",
        "expected": expected,
        "verdict": verdict if role == "secondary" else "",
        "parsed": {
            "label": label,
            "confidence": 8.0,
            "evidence_quality": evidence,
            "reasoning_completeness": reasoning,
            "ground_truth_alignment": alignment,
            "missing_evidence": ["x"] * missing,
            "contradictions": [],
        },
    }


def test_summarize_primary_metrics():
    records = [
        _result("primary", "supported"),
        _result("primary", "unsupported", evidence=2.0, missing=2),
    ]
    summary = _summarize(records)
    assert summary["n_parsed"] == 2
    assert summary["supported"] == 1
    assert summary["unsupported"] == 1
    assert summary["unsupported_claim_rate"] == 0.5
    assert summary["mean_evidence_quality"] == 5.0
    assert summary["mean_evidence_completeness"] == 8.5  # (10 + 7) / 2
    assert summary["missing_evidence_total"] == 2


def test_secondary_extras_quality_breakdown():
    records = [
        _result("secondary", "supported", verdict="confirmed"),
        _result("secondary", "supported", verdict="rejected", expected="vulnerable",
                evidence=4.0),
        _result("secondary", "supported", verdict="inconclusive", expected="vulnerable",
                evidence=6.0),
        _result("secondary", "supported", verdict="rejected", expected="safe", evidence=9.0),
    ]
    extras = _secondary_extras(records)
    assert extras["verdict_counts"] == {"confirmed": 1, "rejected": 2, "inconclusive": 1}
    assert extras["verdict_correct_rate"] == 0.5  # confirmed TP + rejected safe TN
    assert extras["rejection_quality"] == 6.5
    assert extras["inconclusive_quality"] == 6.0
    assert extras["probe_adequacy"] == 6.75


def test_consistency_measures_repeat_agreement():
    a1 = {**_result("primary", "supported"), "parsed": {**_result("primary", "supported")["parsed"]}}
    a2 = {**_result("primary", "supported"), "parsed": {**_result("primary", "supported")["parsed"]}}
    b2 = {**_result("primary", "unsupported"), "parsed": {**_result("primary", "unsupported")["parsed"]}}
    a2["finding_id"] = b2["finding_id"] = "f2"

    out = _consistency([a1, a2, b2])
    assert out["repeat_groups"] == 1
    assert out["label_agreement"] == 0.0  # f2 repeats disagree (supported vs unsupported)


def test_input_hash_changes_with_model_and_role():
    payload = {"case": {"id": "c"}}
    assert _input_hash("primary", payload, "p/m") != _input_hash("secondary", payload, "p/m")
    assert _input_hash("primary", payload, "p/m") != _input_hash("primary", payload, "p/n")
    assert _input_hash("primary", payload, "p/m") == _input_hash("primary", payload, "p/m")
