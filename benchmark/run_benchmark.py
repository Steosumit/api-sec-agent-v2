#!/usr/bin/env python3
"""Endpoint-discovery benchmark runner for api-sec-agent.

Scores whether the pipeline discovers the ground-truth endpoints declared in
``benchmark/cases/*.yaml``. Discovery/sequencing runs once per target, so one
benchmark "run" is a single full pipeline invocation and endpoint discovery is
reported as *coverage*, not per-case TP/FP.

Usage
-----
    python benchmark/run_benchmark.py --dry-run
    python benchmark/run_benchmark.py --runs 3
    python benchmark/run_benchmark.py --score-only

Outputs
-------
    benchmark/results/<target>-r<N>/agent_output.txt
    benchmark/results/<target>-r<N>/agent_stderr.txt
    benchmark/results/<target>-r<N>/run_meta.json
    benchmark/results/<target>-r<N>/llm_telemetry.jsonl
    benchmark/results/<target>-r<N>/discovery_results.jsonl
    benchmark/results/<target>-r<N>/primary_findings.jsonl
    benchmark/results/<target>-r<N>/discovery_eval.json
    benchmark/results/discovery_results.csv
    benchmark/results/discovery_summary.csv

A run that crashes or times out is reported as ``status=failed`` with the
underlying error (taken from the tail of the pipeline's traceback) instead of
being silently scored as 0% coverage. Use ``--fail-fast`` to stop at the first
failure; the process exits non-zero when every run failed.

Two telemetry sources are scored:
  * raw discovery  -> discovery_results.jsonl : {discovered_endpoints:[{url,method,...}]}
  * approved flow  -> llm_telemetry.jsonl     : {source:"sequencing.workflow", workflow_sequence:[...]}

The matcher is route-aware: ``/books/v1/{book_title}`` (from OpenAPI ingest)
matches ``/books/v1/victim-book`` (from the case file) and vice-versa, while a
literal ``/users/v1/login`` does NOT satisfy ``/users/v1/name2``.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import yaml

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
DEFAULT_GROUND_TRUTH = BENCH_DIR / "ground_truth.yaml"
RESULTS_DIR = BENCH_DIR / "results"

SEED_BOOK_TITLE = "victim-book"
SEED_BOOK_SECRET = "victim-secret-123"


# --------------------------------------------------------------------------- #
# Case loading
# --------------------------------------------------------------------------- #
def _load_yaml(path: Path):
    with path.open() as fh:
        return yaml.safe_load(fh)


def load_cases(
    gt_path: Path,
    only_ids: set[str] | None = None,
    include_destructive: bool = False,
) -> tuple[dict, list[dict]]:
    """Return (ground_truth, resolved cases). Each case is merged with its GT entry."""
    gt = _load_yaml(gt_path) or {}
    cases_dir = gt_path.parent / "cases"
    cache: dict[str, list[dict]] = {}

    resolved: list[dict] = []
    for entry in gt.get("cases", []):
        cid = entry["id"]
        if only_ids and cid not in only_ids:
            continue
        if entry.get("destructive") and not include_destructive:
            continue

        fname = entry["file"]
        if fname not in cache:
            data = _load_yaml(cases_dir / fname) or []
            if isinstance(data, dict):
                data = [data]
            cache[fname] = data
        match = next((c for c in cache[fname] if c.get("id") == cid), None)
        if match is None:
            print(f"[warn] case '{cid}' not found in {fname} — skipping", file=sys.stderr)
            continue

        case = dict(match)
        case["_expected"] = entry.get("expected", case.get("expected_result", "vulnerable"))
        case["_destructive"] = bool(entry.get("destructive", False))
        resolved.append(case)

    return gt, resolved


# --------------------------------------------------------------------------- #
# Route-aware matching
# --------------------------------------------------------------------------- #
def _path(url: str) -> str:
    return urlsplit(url).path.rstrip("/") or "/"


def _route_re(pattern: str) -> re.Pattern:
    """Compile a path into an anchored regex, treating {param} as one segment."""
    p = pattern.split("?")[0].rstrip("/") or "/"
    segs = []
    for seg in p.split("/"):
        if seg.startswith("{") and seg.endswith("}"):
            segs.append("[^/]+")
        else:
            # handle embedded placeholders like {id}.json as well
            esc = re.escape(seg)
            esc = re.sub(r"\\\{[^/]+?\\\}", "[^/]+", esc)
            segs.append(esc)
    return re.compile("^" + "/".join(segs) + "/?$")


def paths_match(
    expected: str,
    discovered_url: str,
    literal_routes: frozenset[str] = frozenset(),
) -> bool:
    """Match concrete/templated paths, disambiguating literal vs parameter routes.

    ``literal_routes`` are statically-declared paths (no ``{param}``) from the
    target's OpenAPI spec. If the expected path is itself a literal route
    (e.g. ``/users/v1/_debug``), a templated discovered path
    (``/users/v1/{username}``) must NOT satisfy it — otherwise ``{username}``
    would also swallow ``login`` and ``register``.
    """
    e = expected.split("?")[0].rstrip("/") or "/"
    d = _path(discovered_url)
    if e == d:
        return True

    if "{" in d:
        # discovered is a template: only match a concrete expected path that is
        # not itself a statically-declared literal route.
        if e in literal_routes:
            return False
        if _route_re(d).match(e):
            return True
    elif "{" in e:
        # Symmetric guard: a templated expected path must not swallow a
        # concrete discovered path that is itself a literal route (e.g.
        # expected ``/users/v1/{username}`` vs discovered ``/users/v1/_debug``).
        if d in literal_routes:
            return False
        if _route_re(e).match(d):
            return True
    return False


def endpoint_hit(
    expected: str,
    method: str,
    endpoints: list[dict],
    literal_routes: frozenset[str] = frozenset(),
) -> str | None:
    """Return the first discovered URL that satisfies (path, method), else None."""
    want = (method or "").strip().upper()
    for ep in endpoints:
        url = ep.get("url") or ""
        if not url:
            continue
        got = (ep.get("method") or "").strip().upper()
        if want and got and want != got:
            continue
        if paths_match(expected, url, literal_routes):
            return url
    return None


def load_literal_routes(base_url: str, timeout: float = 5.0) -> frozenset[str]:
    """Fetch the target's OpenAPI spec and return its statically-declared paths."""
    if not base_url:
        return frozenset()
    for probe in ("/openapi.json", "/swagger.json", "/v3/api-docs"):
        try:
            with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as c:
                resp = c.get(f"{base_url.rstrip('/')}{probe}")
            if resp.status_code != 200:
                continue
            spec = resp.json()
            paths = spec.get("paths") if isinstance(spec, dict) else None
            if not isinstance(paths, dict):
                continue
            return frozenset(p.rstrip("/") or "/" for p in paths if "{" not in p)
        except Exception:  # noqa: BLE001
            continue
    return frozenset()


# --------------------------------------------------------------------------- #
# Telemetry parsing
# --------------------------------------------------------------------------- #
def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out: list[dict] = []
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
    return out


def _read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _last_error_line(stderr: str, max_len: int = 300) -> str:
    """Pick the most useful line out of a Python traceback, e.g.
    ``openai.APIConnectionError: Connection error.``"""
    lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
    for line in reversed(lines):
        if re.match(r"^[A-Za-z_][\w.]*(Error|Exception)\b", line):
            return line if len(line) <= max_len else line[:max_len] + "..."
    if not lines:
        return ""
    tail = lines[-1]
    return tail if len(tail) <= max_len else tail[:max_len] + "..."


def detect_failure(run_dir: Path, meta: dict) -> str:
    """Return a human-readable failure reason, or "" if the run looks usable."""
    if meta.get("timed_out"):
        return f"pipeline timed out after {meta.get('duration_s', '?')}s"
    exit_code = meta.get("exit_code")
    if exit_code not in (0, None):
        detail = _last_error_line(_read_text(run_dir / "agent_stderr.txt"))
        return f"pipeline exited with code {exit_code}" + (f": {detail}" if detail else "")
    if not (run_dir / "discovery_results.jsonl").exists():
        if exit_code is None:
            return (
                "no discovery telemetry was written (run crashed or was interrupted; "
                "check agent_stderr.txt)"
            )
        return "pipeline exited cleanly but wrote no discovery telemetry"
    return ""


def _load_run_meta(run_dir: Path) -> dict:
    path = run_dir / "run_meta.json"
    if path.exists():
        try:
            data = json.loads(path.read_text())
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {"exit_code": None, "timed_out": False}


def resolve_literal_routes(
    run_dir: Path, live_routes: frozenset[str] = frozenset()
) -> frozenset[str]:
    """Return literal routes cached in run_meta.json, or fall back to live_routes."""
    cached = _load_run_meta(run_dir).get("literal_routes")
    if isinstance(cached, list) and cached:
        return frozenset(str(r) for r in cached if isinstance(r, str) and r)
    return live_routes


def collect_endpoints(run_dir: Path) -> tuple[list[dict], list[dict]]:
    """Return (raw discovered endpoints, approved workflow steps)."""
    raw: list[dict] = []
    for rec in _read_jsonl(run_dir / "discovery_results.jsonl"):
        eps = rec.get("discovered_endpoints") or []
        if isinstance(eps, list):
            raw.extend(e for e in eps if isinstance(e, dict))

    workflow: list[dict] = []
    for rec in _read_jsonl(run_dir / "llm_telemetry.jsonl"):
        if rec.get("source") != "sequencing.workflow":
            continue
        steps = rec.get("workflow_sequence") or []
        if isinstance(steps, list):
            workflow.extend(s for s in steps if isinstance(s, dict))
    return raw, workflow


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #
def _healthcheck(base_url: str, timeout: float = 5.0) -> bool:
    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as c:
            r = c.get(base_url)
            return r.status_code < 500
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] target not reachable at {base_url}: {exc}", file=sys.stderr)
        return False


def seed_target(base_url: str, username: str, password: str) -> None:
    """Reset VAmPI (GET /createdb) and create the BOLA victim book."""
    base = base_url.rstrip("/")
    try:
        with httpx.Client(verify=False, timeout=15.0, follow_redirects=True) as c:
            c.get(f"{base}/createdb")
            login = c.post(
                f"{base}/users/v1/login",
                json={"username": username, "password": password},
            )
            token = (login.json() or {}).get("auth_token") if login.status_code == 200 else None
            if not token:
                print("[warn] seed login failed; skipping book creation", file=sys.stderr)
                return
            c.post(
                f"{base}/books/v1",
                headers={"Authorization": f"Bearer {token}"},
                json={"book_title": SEED_BOOK_TITLE, "secret": SEED_BOOK_SECRET},
            )
    except Exception as exc:  # noqa: BLE001
        print(f"[warn] seeding failed: {exc}", file=sys.stderr)


def run_pipeline(
    run_dir: Path,
    base_url: str,
    username: str,
    password: str,
    timeout: int | None = None,
    literal_routes: frozenset[str] = frozenset(),
) -> dict:
    run_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    # Updates the env variables to change the location of telemetry files to prevent disturbing the actual pipeline records
    env.update(
        {
            "MODE": "ui",  # skip the :9001 HTTP server thread in headless runs
            "LLM_TELEMETRY_PATH": str(run_dir),
            "DISCOVERY_RESULTS_PATH": str(run_dir),
            "LOOP_TELEMETRY_PATH": str(run_dir),
            "PRIMARY_FINDINGS_PATH": str(run_dir),
            "PYTHONPATH": os.pathsep.join(
                p for p in [str(REPO_ROOT), env.get("PYTHONPATH", "")] if p
            ),
        }
    )

    cmd = [sys.executable, "main.py", "--url", base_url]
    if username:
        cmd += ["--username", username]
    if password:
        cmd += ["--password", password]

    started = datetime.now(timezone.utc)
    timed_out = False
    exit_code = 0
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout= timeout if timeout is not None else None,
        )
        stdout, stderr, exit_code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = -1
        stdout = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode(errors="replace")
        stderr = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode(errors="replace")
        stderr += f"\n[benchmark] pipeline timed out after {timeout}s\n"

    (run_dir / "agent_output.txt").write_text(stdout or "")
    (run_dir / "agent_stderr.txt").write_text(stderr or "")

    meta = {
        "exit_code": exit_code,
        "timed_out": timed_out,
        "started": started.isoformat(),
        "duration_s": round((datetime.now(timezone.utc) - started).total_seconds(), 1),
        "literal_routes": sorted(literal_routes),
    }
    (run_dir / "run_meta.json").write_text(json.dumps(meta, indent=2))
    return meta


def score_run(
    run_id: str,
    cases: list[dict],
    meta: dict,
    run_dir: Path,
    literal_routes: frozenset[str] = frozenset(),
) -> tuple[dict, list[dict]]:
    raw, workflow = collect_endpoints(run_dir)

    rows: list[dict] = []
    hits_any = hits_raw = hits_flow = 0
    for case in cases:
        expected = case.get("endpoint", "")
        method = case.get("method", "")
        m_raw = endpoint_hit(expected, method, raw, literal_routes)
        m_flow = endpoint_hit(expected, method, workflow, literal_routes)
        hit_any = bool(m_raw or m_flow)
        hits_any += hit_any
        hits_raw += bool(m_raw)
        hits_flow += bool(m_flow)
        rows.append(
            {
                "run_id": run_id,
                "case_id": case.get("id", ""),
                "expected_endpoint": expected,
                "method": method,
                "hit_any": hit_any,
                "hit_discovery": bool(m_raw),
                "hit_workflow": bool(m_flow),
                "matched_url": m_raw or m_flow or "",
                "source": "discovery" if m_raw else ("workflow" if m_flow else ""),
            }
        )

    total = len(cases)
    failure = detect_failure(run_dir, meta)
    summary = {
        "run_id": run_id,
        "status": "failed" if failure else "ok",
        "error": failure,
        "expected_total": total,
        "hits_any": hits_any,
        "coverage_any": round(hits_any / total, 4) if total else 0.0,
        "hits_discovery": hits_raw,
        "coverage_discovery": round(hits_raw / total, 4) if total else 0.0,
        "hits_workflow": hits_flow,
        "coverage_workflow": round(hits_flow / total, 4) if total else 0.0,
        "discovered_count": len(raw),
        "workflow_steps": len(workflow),
        **meta,
    }

    eval_payload = {
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "per_case": rows,
        "discovered_endpoints": sorted({e.get("url", "") for e in raw if e.get("url")}),
        "workflow_endpoints": sorted({s.get("url", "") for s in workflow if s.get("url")}),
    }
    (run_dir / "discovery_eval.json").write_text(json.dumps(eval_payload, indent=2))
    return summary, rows


def _write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _existing_run_dirs() -> list[Path]:
    if not RESULTS_DIR.exists():
        return []
    markers = (
        "run_meta.json",
        "discovery_results.jsonl",
        "llm_telemetry.jsonl",
        "agent_stderr.txt",
    )
    return sorted(
        p
        for p in RESULTS_DIR.iterdir()
        if p.is_dir() and any((p / m).exists() for m in markers)
    )


SUMMARY_FIELDS = [
    "run_id", "status", "error", "expected_total", "hits_any", "coverage_any",
    "hits_discovery", "coverage_discovery", "hits_workflow", "coverage_workflow",
    "discovered_count", "workflow_steps", "exit_code", "timed_out",
]

RESULT_FIELDS = [
    "run_id", "case_id", "expected_endpoint", "method", "hit_any",
    "hit_discovery", "hit_workflow", "matched_url", "source",
]


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main() -> int:
    parser = argparse.ArgumentParser(description="Endpoint-discovery benchmark runner")
    parser.add_argument("--ground-truth", type=Path, default=DEFAULT_GROUND_TRUTH)
    parser.add_argument("--runs", type=int, default=3, help="repeated pipeline runs (default 3)")
    parser.add_argument("--cases", default="", help="comma-separated case ids to score")
    parser.add_argument("--include-destructive", action="store_true")
    parser.add_argument("--seed", dest="seed", action="store_true", default=True,
                        help="GET /createdb and create the BOLA victim book before each run")
    parser.add_argument("--no-seed", dest="seed", action="store_false")
    parser.add_argument("--timeout", type=int, default=None, help="per-run timeout seconds")
    parser.add_argument("--dry-run", action="store_true", help="resolve cases and check target, no pipeline")
    parser.add_argument("--score-only", action="store_true", help="re-score existing results/<run>/ dirs")
    parser.add_argument("--fail-fast", action="store_true",
                        help="stop after the first failed run instead of continuing")
    args = parser.parse_args()

    only = {c.strip() for c in args.cases.split(",") if c.strip()} or None
    gt, cases = load_cases(args.ground_truth, only, args.include_destructive)
    base_url = (gt.get("base_url") or "").rstrip("/")

    if not cases:
        print("[error] no benchmark cases resolved", file=sys.stderr)
        return 2

    literal_routes = load_literal_routes(base_url)

    print(f"Target: {base_url}  |  cases: {len(cases)}  |  runs: {args.runs}")
    print(f"Literal routes from spec: {len(literal_routes)}")
    for c in cases:
        print(f"  - {c['id']:<32} {c.get('method',''):<6} {c.get('endpoint','')}")

    if args.dry_run:
        print("\n[dry-run] resolved cases above; target reachable:",
              "yes" if _healthcheck(base_url) else "no")
        return 0

    if args.score_only:
        run_dirs = _existing_run_dirs()
        if not run_dirs:
            print("[error] no existing run dirs under benchmark/results", file=sys.stderr)
            return 2
        summaries, rows = [], []
        for rd in run_dirs:
            s, r = score_run(
                rd.name, cases, _load_run_meta(rd), rd, resolve_literal_routes(rd, literal_routes)
            )
            summaries.append(s)
            rows.extend(r)
            if s["error"]:
                print(f"  [FAILED] {rd.name}: {s['error']}", file=sys.stderr)
        _write_csv(RESULTS_DIR / "discovery_summary.csv", summaries, SUMMARY_FIELDS)
        _write_csv(RESULTS_DIR / "discovery_results.csv", rows, RESULT_FIELDS)
        print(f"[score-only] re-scored {len(run_dirs)} run(s)")
        failed = sum(1 for s in summaries if s["error"])
        if failed:
            print(
                f"[error] {failed}/{len(summaries)} re-scored run(s) failed — "
                "their 0% coverage is not a measurement.",
                file=sys.stderr,
            )
        return 1 if failed == len(summaries) else 0

    if not _healthcheck(base_url):
        print("[error] target unreachable — aborting", file=sys.stderr)
        return 2

    username = ""
    password = ""
    creds = gt.get("seed_credentials") or []
    if creds:
        username = creds[0].get("username", "")
        password = creds[0].get("password", "")

    target = gt.get("target", "target")
    summaries: list[dict] = []
    rows: list[dict] = []
    failed_runs = 0

    for i in range(1, args.runs + 1):
        run_id = f"{target}-r{i}"
        run_dir = RESULTS_DIR / run_id
        if run_dir.exists():
            shutil.rmtree(run_dir)
        print(f"\n=== run {i}/{args.runs}: {run_id} ===")

        if args.seed:
            seed_target(base_url, username, password)

        meta = run_pipeline(run_dir, base_url, username, password, args.timeout, literal_routes)
        summary, run_rows = score_run(run_id, cases, meta, run_dir, literal_routes)
        summaries.append(summary)
        rows.extend(run_rows)

        if summary["error"]:
            failed_runs += 1
            print(f"  [FAILED] {summary['error']}", file=sys.stderr)
            print(f"  see {run_dir / 'agent_stderr.txt'}", file=sys.stderr)
            if args.fail_fast:
                print("[error] --fail-fast set — stopping", file=sys.stderr)
                break
        else:
            print(
                f"  discovery coverage: {summary['hits_discovery']}/{summary['expected_total']} "
                f"({summary['coverage_discovery']:.0%})  |  workflow: "
                f"{summary['hits_workflow']}/{summary['expected_total']}  |  "
                f"raw endpoints: {summary['discovered_count']}"
            )

    _write_csv(RESULTS_DIR / "discovery_summary.csv", summaries, SUMMARY_FIELDS)
    _write_csv(RESULTS_DIR / "discovery_results.csv", rows, RESULT_FIELDS)
    print(f"\nWrote {RESULTS_DIR / 'discovery_summary.csv'}")
    print(f"Wrote {RESULTS_DIR / 'discovery_results.csv'}")

    if failed_runs:
        print(
            f"\n[error] {failed_runs}/{len(summaries)} run(s) failed — their 0% coverage "
            "is not a measurement. Check the run's agent_stderr.txt.",
            file=sys.stderr,
        )
    return 1 if failed_runs == len(summaries) else 0


if __name__ == "__main__":
    sys.exit(main())
