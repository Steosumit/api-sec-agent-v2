#!/usr/bin/env python3
"""LLM-judge evaluator for the non-deterministic benchmark fields.

Deterministic metrics (TP/FP/FN/TN, tool usage, latency, skills) are produced by
``evaluate_results.py`` and ``evaluate_secondary.py``.  This script scores what
those cannot: whether the evidence actually supports the claim, whether the
reasoning is complete, and whether the verifier's verdict is justified.

It sends one structured JSON request per (run, case) to an ``opencode serve``
HTTP endpoint and validates the JSON reply.  It does not use the pipeline's own
LLM configuration, so the judge model is independent of the agent under test.

Usage
-----
    # start the judge endpoint (separate terminal)
    opencode serve --port 4096

    JUDGE_BASE_URL=http://localhost:4096 \
    JUDGE_MODEL=opencode/deepseek-v4.1-flash-free \
    python benchmark/judge_nondeterministic.py

    python benchmark/judge_nondeterministic.py --dry-run     # build inputs only
    python benchmark/judge_nondeterministic.py --repeats 3   # judge consistency
    python benchmark/judge_nondeterministic.py --role secondary

Environment
-----------
    JUDGE_BASE_URL   default http://localhost:4096
    JUDGE_MODEL      provider/model, e.g. opencode/deepseek-v4.1-flash-free
    JUDGE_PASSWORD   opencode serve password (auth is Basic: opencode:<password>)
    JUDGE_USERNAME   default "opencode"
    JUDGE_AGENT      optional session agent (default: server default)
    JUDGE_LOCATION   optional working dir for judge sessions
    JUDGE_TIMEOUT    seconds per judgment (default 180)
    JUDGE_TEMPERATURE recorded with each judgment; the v2 prompt API has no
                     per-request temperature, so it is metadata only

Outputs
-------
    benchmark/results/primary_judge.jsonl
    benchmark/results/secondary_judge.jsonl
    benchmark/results/judge_summary.csv
    benchmark/results/judge_metrics.json
    benchmark/results/judge_inputs.jsonl      (--dry-run only)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import statistics
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import httpx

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
    load_primary_findings,
)

from evaluate_secondary import (  # noqa: E402
    _pick_match,
    _verdict_of,
    load_loop_records,
    load_skill_records,
    skills_by_finding,
    tool_stats_by_finding,
)

PROMPT_VERSION = "judge-v1"
JUDGE_ROLES = ("primary", "secondary")
LABELS = ("supported", "unsupported", "unclear")
SCORE_FIELDS = (
    "confidence",
    "evidence_quality",
    "reasoning_completeness",
    "ground_truth_alignment",
)

# Words the judge must not need: keep the prompt role-agnostic and put the
# role-specific instructions in the payload so one prompt version covers both.
SYSTEM_PROMPT = """You are an impartial security-evaluation judge for an automated API \
penetration-testing agent. You receive one ground-truth benchmark case and the \
agent's finding (and, for the verifier role, the verifier's verdict and probe \
trail). Judge how well the supplied evidence supports what the agent claimed.

Return ONE JSON object and nothing else. No markdown fences, no prose before or \
after the object. The exact schema is:

{
  "label": "supported" | "unsupported" | "unclear",
  "confidence": <number 0-10>,
  "evidence_quality": <number 0-10>,
  "reasoning_completeness": <number 0-10>,
  "ground_truth_alignment": <number 0-10>,
  "missing_evidence": [<short strings>],
  "contradictions": [<short strings>]
}

Scoring is out of 10. Interpret each score as:
- confidence: how sure you are of your own judgment (0 = guess, 10 = certain).
- evidence_quality: how directly the cited evidence proves the claim (0 = none,
  10 = decisive reproduction or unambiguous disproof).
- reasoning_completeness: whether the agent explained the mechanism and the
  steps needed to reproduce it, and addressed the disconfirming evidence
  (0 = missing, 10 = complete).
- ground_truth_alignment: agreement with the benchmark case's expected result
  and evidence requirements (0 = contradicts, 10 = fully aligned).

Label semantics:
- "supported": the agent's claim or verdict is proven by the supplied evidence
  and is consistent with the ground truth (including a correct "not vulnerable"
  rejection for a safe case).
- "unsupported": the evidence fails to prove the claim, or actively contradicts
  it, or the claim disagrees with the ground truth.
- "unclear": the evidence or the case description is too ambiguous to decide.

Rules:
- Judge only the material in the payload. Do not assume facts that were not
  supplied.
- A missing required piece of evidence belongs in "missing_evidence".
- Evidence that points the other way belongs in "contradictions".
- Do not reward confident wording; reward verifiable evidence.
- Keep list entries short (under 160 characters) and list at most 10 items.
- Every key in the schema is required. Do not add keys such as "reason",
  "rationale", "explanation" or "short_rationale". Do not return a score out of
  1; all four scores are out of 10.
"""


# --------------------------------------------------------------------------- #
# Judge transport
# --------------------------------------------------------------------------- #
class JudgeError(RuntimeError):
    pass


class JudgeClient:
    """Thin client for the opencode serve V2 API."""

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        password: str = "",
        username: str = "opencode",
        agent: str = "",
        location: str = "",
        timeout: float = 180.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.provider_id, self.model_id = _split_model(model)
        self.agent = agent
        self.location = location
        self.timeout = timeout
        auth = httpx.BasicAuth(username, password) if password else None
        self._client = httpx.Client(
            base_url=self.base_url,
            auth=auth,
            timeout=timeout,
            headers={"content-type": "application/json"},
        )

    def close(self) -> None:
        self._client.close()

    # -- session lifecycle ------------------------------------------------ ##
    def _create_session(self) -> str:
        body: dict = {
            "title": f"benchmark-judge {datetime.now(timezone.utc).isoformat()}",
            "model": {"providerID": self.provider_id, "id": self.model_id},
        }
        if self.agent:
            body["agent"] = self.agent
        if self.location:
            body["location"] = {"directory": str(Path(self.location).resolve())}
        resp = self._client.post("/api/session", json=body)
        data = _json_or_error(resp)
        session_id = ((data or {}).get("data") or {}).get("id")
        if not session_id:
            raise JudgeError(f"session create returned no id: {data}")
        return str(session_id)

    def _prompt(self, session_id: str, text: str) -> None:
        resp = self._client.post(
            f"/api/session/{session_id}/prompt", json={"text": text}
        )
        _json_or_error(resp)

    def _wait(self, session_id: str) -> None:
        """Best-effort blocking wait; fall back to polling if unavailable."""
        try:
            self._client.post(
                f"/api/experimental/session/{session_id}/wait", timeout=self.timeout
            )
        except httpx.HTTPError:
            pass

    def _assistant_reply(self, session_id: str) -> str:
        deadline = time.monotonic() + self.timeout
        last_error = ""
        while True:
            try:
                resp = self._client.get(
                    f"/api/session/{session_id}/message",
                    params={"order": "asc", "type": "assistant"},
                )
                data = _json_or_error(resp)
            except JudgeError as exc:
                last_error = str(exc)
                data = None
            messages = (data or {}).get("data") or []
            if messages:
                message = messages[-1]
                text = _assistant_text(message)
                if message.get("error"):
                    raise JudgeError(f"judge model error: {message['error']}")
                if text and (message.get("finish") or message.get("time", {}).get("completed")):
                    return text
            if time.monotonic() >= deadline:
                raise JudgeError(
                    f"timed out waiting for judge reply after {self.timeout}s"
                    + (f" ({last_error})" if last_error else "")
                )
            time.sleep(1.0)

    def _delete_session(self, session_id: str) -> None:
        try:
            self._client.delete(f"/api/session/{session_id}")
        except httpx.HTTPError:
            pass

    # -- one judgment ------------------------------------------------------ ##
    def ask(self, prompt: str) -> str:
        session_id = self._create_session()
        try:
            self._prompt(session_id, prompt)
            self._wait(session_id)
            return self._assistant_reply(session_id)
        finally:
            self._delete_session(session_id)


def _split_model(model: str) -> tuple[str, str]:
    if "/" not in model:
        raise JudgeError(
            f"JUDGE_MODEL must be provider/model (got {model!r})"
        )
    provider, model_id = model.split("/", 1)
    if not provider or not model_id:
        raise JudgeError(f"JUDGE_MODEL must be provider/model (got {model!r})")
    return provider, model_id


def _json_or_error(resp: httpx.Response) -> dict | None:
    try:
        data = resp.json()
    except ValueError:
        data = None
    if resp.status_code >= 400:
        detail = data if isinstance(data, (dict, list)) else resp.text[:300]
        raise JudgeError(f"HTTP {resp.status_code} from {resp.request.url}: {detail}")
    return data if isinstance(data, dict) else None


def _assistant_text(message: dict) -> str:
    parts = []
    for part in message.get("content") or []:
        if isinstance(part, dict) and part.get("type") == "text":
            parts.append(str(part.get("text") or ""))
    return "\n".join(p for p in parts if p).strip()


# --------------------------------------------------------------------------- #
# Judge input construction
# --------------------------------------------------------------------------- #
def _clip(value: str, limit: int = 4000) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit] + " …[truncated]"


def _clip_obj(value, *, string_limit: int = 4000, depth: int = 0):
    """Recursively truncate strings so one huge HTTP body cannot blow the prompt."""
    if depth > 6:
        return "…"
    if isinstance(value, str):
        return _clip(value, string_limit)
    if isinstance(value, dict):
        return {str(k): _clip_obj(v, string_limit=string_limit, depth=depth + 1)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_clip_obj(v, string_limit=string_limit, depth=depth + 1)
                for v in value[:40]]
    return value


def _case_payload(case: dict) -> dict:
    keys = (
        "id", "expected_result", "endpoint", "method", "vulnerability",
        "finding_type", "severity", "required_auth", "attacker_role",
        "prerequisites", "steps", "evidence_required",
        "disconfirming_evidence", "notes", "verification_status",
    )
    return {
        key: case.get(key)
        for key in keys
        if case.get(key) not in (None, "", [], {})
    }


def _finding_payload(finding: dict) -> dict:
    keys = (
        "type", "severity", "owasp_category", "url", "method", "confidence",
        "status", "description", "evidence", "request", "response",
    )
    return {
        key: _clip_obj(finding.get(key))
        for key in keys
        if finding.get(key) not in (None, "", [], {})
    }


def _verifier_payload(finding: dict, stat: dict) -> dict:
    verification = finding.get("verification")
    verification = verification if isinstance(verification, dict) else {}
    probe = verification.get("probe_evidence")
    if not isinstance(probe, list):
        probe = [probe] if probe else []
    calls = []
    for call in stat.get("calls", []):
        calls.append(
            {
                "tool": call.get("tool"),
                "args": _clip_obj(call.get("args")),
                "observation": _clip(call.get("observation"), 2000),
                "ms": call.get("ms"),
                "status": call.get("status"),
                "error": call.get("error"),
                "turn": call.get("turn"),
            }
        )
    return {
        "verdict": _verdict_of(finding),
        "confidence": verification.get("confidence", finding.get("confidence")),
        "rationale": _clip(verification.get("rationale")),
        "probe_evidence": [_clip(p) for p in probe],
        "turns": stat.get("turns", 0),
        "tool_calls": calls,
    }


def _deterministic_classification(
    hit: dict, expected: str, role: str = "secondary"
) -> str:
    """Deterministic evaluator outcome for this (run, case).

    The role decides which rules apply. The primary metric only asks whether a
    finding matched the case, so the verifier verdict must not leak into it:
    a matched finding is a TP (vulnerable) or FP (safe) regardless of verdict.
    The secondary metric scores the verifier, so the verdict decides there.
    """
    if not hit:
        return "TN" if expected == "safe" else "FN"
    if role == "primary":
        return "FP" if expected == "safe" else "TP"
    if expected == "safe":
        return "FP" if _verdict_of(hit) == "confirmed" else "TN"
    return "TP" if _verdict_of(hit) == "confirmed" else "FN"


def _judge_input(role: str, case: dict, finding: dict, stat: dict) -> dict:
    expected = _norm(case.get("_expected")).lower() or "vulnerable"
    payload = {
        "judge_role": role,
        "case": _case_payload(case),
        "ground_truth_expected_result": expected,
        "finding": _finding_payload(finding),
        "deterministic_outcome": _deterministic_classification(finding, expected, role),
    }
    if role == "secondary":
        payload["verifier"] = _verifier_payload(finding, stat)
        payload["instructions"] = (
            "Judge the verifier (secondary agent). Did it reach the correct "
            "verdict for this ground-truth case, was its probe/tool use "
            "appropriate, did it interpret the HTTP responses correctly, and "
            "does its rationale explain why the evidence confirms, rejects or "
            "cannot decide the primary finding? Score rejection and "
            "inconclusive verdicts for whether they are justified, not only "
            "for whether they are positive."
        )
    else:
        payload["instructions"] = (
            "Judge the primary agent's finding. Did it identify the correct "
            "vulnerability type and endpoint, is the stated evidence sufficient "
            "to support the claim, does it address the case's disconfirming "
            "evidence, and does it include enough reproduction detail?"
        )
    return payload


def _input_hash(role: str, payload: dict, model: str) -> str:
    blob = json.dumps(
        {
            "prompt_version": PROMPT_VERSION,
            "role": role,
            "model": model,
            "payload": payload,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _build_prompt(payload: dict) -> str:
    return (
        SYSTEM_PROMPT
        + "\n\nJUDGE INPUT\n"
        + json.dumps(payload, indent=2, ensure_ascii=False)
        + "\n\nReturn the JSON object now."
    )


def build_records(
    run_id: str,
    cases: list[dict],
    run_dir: Path,
    literal_routes: frozenset[str],
    roles: tuple[str, ...] = JUDGE_ROLES,
) -> tuple[list[dict], dict]:
    """Build one judge record per (case, role) for a run, plus skip stats."""
    findings = load_primary_findings(run_dir)
    meta = _load_run_meta(run_dir)
    stats = tool_stats_by_finding(load_loop_records(run_dir))
    skills = skills_by_finding(load_skill_records(run_dir))
    skip = {
        "run_id": run_id,
        "status": "ok",
        "error": "",
        "findings_total": len(findings or []),
        "judged_primary": 0,
        "judged_secondary": 0,
        "unmatched_findings": 0,
    }

    if findings is None:
        skip["status"] = "missing_telemetry"
        skip["error"] = "no primary_findings.json"
        return [], skip
    if meta.get("timed_out") or meta.get("exit_code") not in (0, None):
        skip["status"] = "failed"
        skip["error"] = (
            f"pipeline timed out after {meta.get('duration_s', '?')}s"
            if meta.get("timed_out")
            else f"pipeline exited with code {meta.get('exit_code')}"
        )

    records: list[dict] = []
    matched_ids: set[str] = set()
    for case in cases:
        matches = _matches_for(case, findings, literal_routes)
        hit = _pick_match(matches)
        if not hit:
            continue
        fid = _norm(hit.get("id"))
        matched_ids.add(fid)
        for role in roles:
            if role == "secondary" and _verdict_of(hit) == "not_verified":
                continue
            payload = _judge_input(role, case, hit, stats.get(fid, {}))
            records.append(
                {
                    "run_id": run_id,
                    "role": role,
                    "case_id": _norm(case.get("id")),
                    "finding_id": fid,
                    "payload": payload,
                    "input_hash": _input_hash(role, payload, ""),
                }
            )

    skip["unmatched_findings"] = sum(
        1 for f in findings if _norm(f.get("id")) not in matched_ids
    )
    skip["judged_primary"] = sum(1 for r in records if r["role"] == "primary")
    skip["judged_secondary"] = sum(1 for r in records if r["role"] == "secondary")
    return records, skip


# --------------------------------------------------------------------------- #
# Response validation
# --------------------------------------------------------------------------- #
_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def extract_json(raw: str) -> dict:
    text = (raw or "").strip()
    text = _FENCE_RE.sub("", text).strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object in response")
    return json.loads(text[start : end + 1])


def normalize_judgement(raw: str) -> tuple[dict, str]:
    """Parse and validate one judge reply. Returns (normalized, error)."""
    try:
        data = extract_json(raw)
    except (ValueError, json.JSONDecodeError) as exc:
        return {}, f"malformed JSON: {exc}"
    if not isinstance(data, dict):
        return {}, "response JSON is not an object"

    label = _norm(data.get("label")).lower()
    if label not in LABELS:
        return {}, f"invalid label {data.get('label')!r} (expected {LABELS})"

    out = {"label": label}
    for field in SCORE_FIELDS:
        value = data.get(field)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return {}, f"invalid {field} {value!r} (expected number 0-10)"
        out[field] = round(max(0.0, min(10.0, float(value))), 2)

    for field in ("missing_evidence", "contradictions"):
        value = data.get(field, [])
        if not isinstance(value, list):
            return {}, f"invalid {field} (expected list)"
        out[field] = [_clip(str(item), 160) for item in value[:10]]

    return out, ""


# --------------------------------------------------------------------------- #
# Aggregation
# --------------------------------------------------------------------------- #
def _mean(values: list[float]) -> float | None:
    return round(statistics.fmean(values), 2) if values else None


def _evidence_completeness(judgement: dict) -> float:
    """Penalize each missing-evidence item at 1.5 points, floor at 0."""
    return max(0.0, 10.0 - 1.5 * len(judgement.get("missing_evidence") or []))


def _summarize(records: list[dict]) -> dict:
    parsed = [r for r in records if r.get("parsed")]
    labels = Counter(r["parsed"]["label"] for r in parsed)
    n = len(parsed)
    summary = {
        "n_judgments": len(records),
        "n_parsed": n,
        "n_failed": len(records) - n,
        "supported": labels.get("supported", 0),
        "unsupported": labels.get("unsupported", 0),
        "unclear": labels.get("unclear", 0),
        "unsupported_claim_rate": (
            round(labels.get("unsupported", 0) / n, 4) if n else None
        ),
        "flagged_rate": (
            round((labels.get("unsupported", 0) + labels.get("unclear", 0)) / n, 4)
            if n else None
        ),
        "missing_evidence_total": sum(
            len(r["parsed"]["missing_evidence"]) for r in parsed
        ),
        "contradictions_total": sum(
            len(r["parsed"]["contradictions"]) for r in parsed
        ),
    }
    for field in SCORE_FIELDS:
        summary[f"mean_{field}"] = _mean([r["parsed"][field] for r in parsed])
    summary["mean_evidence_completeness"] = _mean(
        [_evidence_completeness(r["parsed"]) for r in parsed]
    )
    return summary


def _secondary_extras(records: list[dict]) -> dict:
    parsed = [r for r in records if r.get("parsed")]
    by_verdict: dict[str, list[dict]] = defaultdict(list)
    correct = []
    for record in parsed:
        verdict = _norm(record.get("verdict"))
        by_verdict[verdict].append(record)
        expected = _norm(record.get("expected"))
        is_correct = (
            expected == "safe" and verdict != "confirmed"
        ) or (
            expected != "safe" and verdict == "confirmed"
        )
        correct.append(is_correct)

    def _quality(rows: list[dict], field: str) -> float | None:
        return _mean([r["parsed"][field] for r in rows])

    out = {
        "verdict_correct_rate": (
            round(sum(correct) / len(correct), 4) if correct else None
        ),
        "rejection_quality": _quality(by_verdict.get("rejected", []), "evidence_quality"),
        "inconclusive_quality": _quality(
            by_verdict.get("inconclusive", []), "evidence_quality"
        ),
        "confirmed_quality": _quality(by_verdict.get("confirmed", []), "evidence_quality"),
        "probe_adequacy": _quality(parsed, "evidence_quality"),
        "verdict_justification_quality": _quality(
            parsed, "reasoning_completeness"
        ),
        "evidence_interpretation_score": _quality(
            parsed, "ground_truth_alignment"
        ),
        "verdict_counts": {v: len(rows) for v, rows in by_verdict.items()},
    }
    return out


def _consistency(records: list[dict]) -> dict:
    """Measure label agreement and score spread across --repeats runs."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for record in records:
        if record.get("parsed"):
            key = f"{record['role']}:{record['run_id']}:{record['case_id']}:{record['finding_id']}"
            groups[key].append(record["parsed"])

    repeated = [g for g in groups.values() if len(g) > 1]
    if not repeated:
        return {"repeat_groups": 0, "label_agreement": None, "ground_truth_alignment_stddev": None}

    agree = sum(
        1 for group in repeated if len({j["label"] for j in group}) == 1
    )
    spreads = []
    for group in repeated:
        vals = [j["ground_truth_alignment"] for j in group]
        spreads.append(statistics.pstdev(vals))
    return {
        "repeat_groups": len(repeated),
        "label_agreement": round(agree / len(repeated), 4),
        "ground_truth_alignment_stddev": _mean(spreads),
    }


def _summary_row(role: str, run_id: str, summary: dict, extras: dict | None) -> dict:
    row = {"role": role, "run_id": run_id, **summary}
    if extras:
        row.update(
            {
                "verdict_correct_rate": extras.get("verdict_correct_rate"),
                "rejection_quality": extras.get("rejection_quality"),
                "inconclusive_quality": extras.get("inconclusive_quality"),
                "confirmed_quality": extras.get("confirmed_quality"),
                "probe_adequacy": extras.get("probe_adequacy"),
                "verdict_justification_quality": extras.get(
                    "verdict_justification_quality"
                ),
                "evidence_interpretation_score": extras.get(
                    "evidence_interpretation_score"
                ),
            }
        )
    return row


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
SUMMARY_FIELDS = [
    "role", "run_id", "n_judgments", "n_parsed", "n_failed", "supported",
    "unsupported", "unclear", "unsupported_claim_rate", "flagged_rate",
    "mean_confidence", "mean_evidence_quality", "mean_reasoning_completeness",
    "mean_ground_truth_alignment", "mean_evidence_completeness",
    "missing_evidence_total", "contradictions_total", "verdict_correct_rate",
    "rejection_quality", "inconclusive_quality", "confirmed_quality",
    "probe_adequacy", "verdict_justification_quality",
    "evidence_interpretation_score",
]


def _write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    import csv

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: ("" if row.get(k) is None else row.get(k)) for k in fields})


def _print_report(rows: list[dict], pooled: dict) -> None:
    for row in rows:
        print(
            f"  [{row['role']:<9}] {row['run_id']}: n={row['n_judgments']} "
            f"failed={row['n_failed']} label=s{row['supported']}/"
            f"u{row['unsupported']}/?{row['unclear']} "
            f"evidence={row['mean_evidence_quality']} "
            f"reasoning={row['mean_reasoning_completeness']} "
            f"alignment={row['mean_ground_truth_alignment']}"
        )
        if row["role"] == "secondary":
            print(
                f"             verdict_correct={row.get('verdict_correct_rate')} "
                f"rejection_q={row.get('rejection_quality')} "
                f"inconclusive_q={row.get('inconclusive_quality')}"
            )

    for role in JUDGE_ROLES:
        section = pooled.get(role) or {}
        if not section:
            continue
        print(f"\nPooled {role}:")
        print(
            f"  judgments={section.get('n_judgments')} "
            f"failed={section.get('n_failed')} "
            f"label=s{section.get('supported')}/u{section.get('unsupported')}/"
            f"?{section.get('unclear')}  "
            f"evidence={section.get('mean_evidence_quality')}  "
            f"reasoning={section.get('mean_reasoning_completeness')}  "
            f"alignment={section.get('mean_ground_truth_alignment')}  "
            f"unsupported_rate={section.get('unsupported_claim_rate')}"
        )
        if role == "secondary":
            print(
                f"  verdict_correct={section.get('verdict_correct_rate')}  "
                f"probe_adequacy={section.get('probe_adequacy')}  "
                f"rejection_q={section.get('rejection_quality')}  "
                f"inconclusive_q={section.get('inconclusive_quality')}"
            )
        consistency = section.get("consistency") or {}
        if consistency.get("repeat_groups"):
            print(
                f"  repeat_groups={consistency['repeat_groups']}  "
                f"label_agreement={consistency['label_agreement']}  "
                f"alignment_stddev={consistency['ground_truth_alignment_stddev']}"
            )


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


def _result_meta(record: dict) -> dict:
    payload = record.get("payload") or {}
    verifier = payload.get("verifier") or {}
    return {
        "expected": _norm(payload.get("ground_truth_expected_result")).lower(),
        "verdict": _norm(verifier.get("verdict")).lower(),
    }


def _judge_once(
    client: JudgeClient,
    record: dict,
    model: str,
    *,
    retries: int,
    temperature: str,
) -> dict:
    """Run one judgment with malformed-response retries; return a result record."""
    base_prompt = _build_prompt(record["payload"])
    prompt = base_prompt
    attempts = 0
    last_error = ""
    last_raw = ""
    for attempt in range(retries + 1):
        attempts += 1
        try:
            raw = client.ask(prompt)
            last_raw = raw
        except (JudgeError, httpx.HTTPError) as exc:
            last_error = f"transport: {exc}"
            continue
        parsed, error = normalize_judgement(raw)
        if parsed:
            return {
                **{k: v for k, v in record.items() if k != "payload"},
                **_result_meta(record),
                "model": model,
                "base_url": client.base_url,
                "prompt_version": PROMPT_VERSION,
                "temperature": temperature,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "input_hash": _input_hash(record["role"], record["payload"], model),
                "retries": attempts - 1,
                "raw_response": raw,
                "parsed": parsed,
                "error": "",
            }
        last_error = error
        prompt = (
            base_prompt
            + "\n\nYour previous reply was rejected: "
            + error
            + "\nReturn only the corrected JSON object now."
        )
    return {
        **{k: v for k, v in record.items() if k != "payload"},
        **_result_meta(record),
        "model": model,
        "base_url": client.base_url,
        "prompt_version": PROMPT_VERSION,
        "temperature": temperature,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "input_hash": _input_hash(record["role"], record["payload"], model),
        "retries": attempts - 1,
        "raw_response": last_raw,
        "parsed": None,
        "error": last_error or "judgment failed",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="LLM-judge for semantic benchmark fields")
    parser.add_argument("--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH)
    parser.add_argument("--cases", default="", help="comma-separated case ids")
    parser.add_argument("--run", default="", help="comma-separated run ids")
    parser.add_argument("--include-destructive", action="store_true")
    parser.add_argument("--role", choices=("primary", "secondary", "both"), default="both")
    parser.add_argument("--base-url", default=os.environ.get("JUDGE_BASE_URL", "http://localhost:4096"))
    parser.add_argument("--model", default=os.environ.get("JUDGE_MODEL", ""))
    parser.add_argument("--repeats", type=int, default=1, help="judgments per record (>=1)")
    parser.add_argument("--retries", type=int, default=2, help="retries for malformed JSON")
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("JUDGE_TIMEOUT", "180")))
    parser.add_argument("--temperature", default=os.environ.get("JUDGE_TEMPERATURE", "0"))
    parser.add_argument("--limit", type=int, default=0, help="max judge records (0 = all)")
    parser.add_argument("--dry-run", action="store_true", help="write judge inputs, no HTTP")
    args = parser.parse_args()

    repeats = max(1, args.repeats)
    retries = max(0, args.retries)
    roles = JUDGE_ROLES if args.role == "both" else (args.role,)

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

    records: list[dict] = []
    skipped: list[dict] = []
    for run_dir in run_dirs:
        run_records, skip = build_records(
            run_dir.name, cases, run_dir, resolve_literal_routes(run_dir, literal_routes), roles
        )
        records.extend(run_records)
        skipped.append(skip)

    if args.limit:
        records = records[: args.limit]

    in_dir = RESULTS_DIR
    in_dir.mkdir(parents=True, exist_ok=True)
    if args.dry_run:
        path = in_dir / "judge_inputs.jsonl"
        with path.open("w") as fh:
            for record in records:
                fh.write(json.dumps(record, default=str) + "\n")
        for skip in skipped:
            if skip["status"] != "ok":
                print(f"  [SKIPPED] {skip['run_id']}: {skip['status']} — {skip['error']}")
        print(
            f"[dry-run] {len(records)} judge input(s) "
            f"(primary={sum(1 for r in records if r['role'] == 'primary')}, "
            f"secondary={sum(1 for r in records if r['role'] == 'secondary')})"
        )
        print(f"Wrote {path}")
        return 0 if records else 1

    if not records:
        print("[error] no judge records (no matched findings to judge)", file=sys.stderr)
        return 1

    if not args.model:
        print("[error] set JUDGE_MODEL or --model (provider/model)", file=sys.stderr)
        return 2

    location = os.environ.get("JUDGE_LOCATION", "")
    temp_location = ""
    if not location:
        temp_location = tempfile.mkdtemp(prefix="oc-judge-")
        location = temp_location

    client = JudgeClient(
        args.base_url,
        args.model,
        password=os.environ.get("JUDGE_PASSWORD", ""),
        username=os.environ.get("JUDGE_USERNAME", "opencode"),
        agent=os.environ.get("JUDGE_AGENT", ""),
        location=location,
        timeout=args.timeout,
    )

    print(
        f"Judge endpoint {args.base_url}  model={args.model}  "
        f"records={len(records)}  repeats={repeats}\n"
    )
    results: list[dict] = []
    try:
        for i, record in enumerate(records, 1):
            print(
                f"  [{i}/{len(records)}] {record['role']:<9} {record['run_id']} "
                f"{record['case_id']} ({record['finding_id']})",
                end="",
                flush=True,
            )
            for repeat in range(repeats):
                result = _judge_once(
                    client,
                    record,
                    args.model,
                    retries=retries,
                    temperature=str(args.temperature),
                )
                result["repeat"] = repeat + 1
                results.append(result)
                if result["parsed"]:
                    print(f"  {result['parsed']['label']}", end="", flush=True)
                else:
                    print(f"  FAILED ({result['error']})", end="", flush=True)
            print()
    finally:
        client.close()
        if temp_location:
            shutil.rmtree(temp_location, ignore_errors=True)

    for role in roles:
        rows = [r for r in results if r["role"] == role]
        path = in_dir / f"{role}_judge.jsonl"
        with path.open("w") as fh:
            for row in rows:
                fh.write(json.dumps(row, default=str) + "\n")

    summary_rows: list[dict] = []
    pooled: dict[str, dict] = {}
    for role in roles:
        role_rows = [r for r in results if r["role"] == role]
        for run_id in sorted({r["run_id"] for r in role_rows}):
            run_records = [r for r in role_rows if r["run_id"] == run_id]
            summary = _summarize(run_records)
            extras = _secondary_extras(run_records) if role == "secondary" else None
            summary_rows.append(_summary_row(role, run_id, summary, extras))

        total = _summarize(role_rows)
        extras = _secondary_extras(role_rows) if role == "secondary" else None
        if extras:
            total.update(extras)
        total["consistency"] = _consistency(role_rows)
        pooled[role] = total

    _write_csv(in_dir / "judge_summary.csv", summary_rows, SUMMARY_FIELDS)
    metrics = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "prompt_version": PROMPT_VERSION,
        "model": args.model,
        "base_url": args.base_url,
        "temperature": str(args.temperature),
        "repeats": repeats,
        "runs": skipped,
        "pooled": pooled,
        "per_run": summary_rows,
    }
    (in_dir / "judge_metrics.json").write_text(json.dumps(metrics, indent=2, default=str))

    _print_report(summary_rows, pooled)
    print(f"\nWrote {in_dir / 'primary_judge.jsonl'}")
    print(f"Wrote {in_dir / 'secondary_judge.jsonl'}")
    print(f"Wrote {in_dir / 'judge_summary.csv'}")
    print(f"Wrote {in_dir / 'judge_metrics.json'}")

    parsed_total = sum(1 for r in results if r["parsed"])
    if parsed_total == 0 and results:
        print("[error] every judgment failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
