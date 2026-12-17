#!/usr/bin/env python3
"""
Telemetry + Benchmark Dashboard — zero-dependency browser UI.

Run:
    python dashboard.py                  # default port 8080
    python dashboard.py --port 9090      # custom port

Telemetry: JSONL sources from TELEMETRY_SOURCES below.
Benchmark: auto-discovered JSON under benchmark/results/ (sidebar →
Benchmark), plus drag-and-drop / file-picker upload of any .json/.jsonl
(parsed locally in the browser, rendered as tables).

To add a new JSONL source, append an entry to TELEMETRY_SOURCES below.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from src.api_sec_agent.telemetry import LLM_TELEMETRY_FILE as LLM_TELEMETRY_PATH, DISCOVERY_TELEMETRY_FILE as DISCOVERY_RESULTS_PATH, LOOP_TELEMETRY_FILE as LOOP_TELEMETRY_PATH

# ──────────────────────────────────────────────────────────────
# SOURCE REGISTRY — add new JSONL files here
# ──────────────────────────────────────────────────────────────

TELEMETRY_SOURCES = {
    "llm": {
        "file": LLM_TELEMETRY_PATH,
        "label": "LLM Calls",
        "columns": [
            {"key": "timestamp", "label": "Time", "type": "datetime"},
            {"key": "source", "label": "Source", "type": "badge"},
            {"key": "parsed_ok", "label": "Status", "type": "status"},
            {"key": "turn", "label": "Turn", "type": "text"},
            {"key": "error", "label": "Error", "type": "text"},
            {"key": "tool_calls", "label": "Tool Calls", "type": "count"},
        ],
        "expand_fields": [
            "system_prompt",
            "human_prompt",
            "raw_response",
            "canonical_output",
            "tool_calls",
        ],
        "filters": ["source"],
        "sort_default": "-timestamp",
    },
    "discovery": {
        "file": DISCOVERY_RESULTS_PATH,
        "label": "Discovery Results",
        "columns": [
            {"key": "timestamp", "label": "Time", "type": "datetime"},
            {"key": "status", "label": "Status", "type": "badge"},
            {"key": "discovered_endpoints", "label": "Endpoints", "type": "count"},
            {"key": "skipped_endpoints", "label": "Skipped", "type": "count"},
        ],
        "expand_fields": [
            "discovered_endpoints",
            "skipped_endpoints",
        ],
        "filters": ["status"],
        "sort_default": "-timestamp",
    },
    "verify_loop": {
        "file": LOOP_TELEMETRY_PATH,
        "label": "Verify Loop",
        "columns": [
            {"key": "timestamp", "label": "Time", "type": "datetime"},
            {"key": "phase", "label": "Phase", "type": "badge"},
            {"key": "finding_id", "label": "Finding", "type": "text"},
            {"key": "tool", "label": "Tool", "type": "badge"},
            {"key": "status", "label": "HTTP", "type": "text"},
            {"key": "ms", "label": "ms", "type": "count"},
        ],
        "expand_fields": [
            "args",
            "observation",
            "rationale",
            "evidence",
        ],
        "filters": ["phase", "tool", "status"],
        "sort_default": "-timestamp",
    },
}

# ──────────────────────────────────────────────────────────────
# Data layer
# ──────────────────────────────────────────────────────────────

DATA_DIR = Path(__file__).resolve().parent


def _dot_get(obj, key):
    for part in key.split("."):
        if obj is None:
            return None
        if isinstance(obj, dict):
            obj = obj.get(part)
        elif isinstance(obj, list) and part.isdigit():
            idx = int(part)
            obj = obj[idx] if idx < len(obj) else None
        else:
            return None
    return obj


def load_source(src_id):
    src = TELEMETRY_SOURCES.get(src_id)
    if not src:
        return []
    path = DATA_DIR / src["file"]
    if not path.exists():
        return []
    rows = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _dedup(rows):
    """Drop byte-identical records in a list."""
    seen = set()
    out = []
    for r in rows:
        key = json.dumps(r, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def build_overview():
    stats = {}
    for src_id, src in TELEMETRY_SOURCES.items():
        rows = load_source(src_id)
        stats[src_id] = {"label": src["label"], "count": len(rows)}
    return stats


# ──────────────────────────────────────────────────────────────
# Benchmark data layer — JSON files under benchmark/results/
# ──────────────────────────────────────────────────────────────

BENCHMARK_DIR = DATA_DIR / "benchmark" / "results"


def list_benchmark_files():
    """All *.json under benchmark/results/, recursively, sorted by path."""
    out = []
    if not BENCHMARK_DIR.exists():
        return out
    for path in sorted(BENCHMARK_DIR.rglob("*.json")):
        try:
            st = path.stat()
        except OSError:
            continue
        rel = path.relative_to(BENCHMARK_DIR)
        out.append({
            "path": str(rel),
            "name": path.name,
            "folder": "." if len(rel.parts) == 1 else str(rel.parent),
            "size": st.st_size,
            "modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        })
    return out


def load_benchmark_file(rel_path):
    """Parse one benchmark JSON file. Path must stay inside BENCHMARK_DIR."""
    base = BENCHMARK_DIR.resolve()
    target = (base / rel_path).resolve()
    if base not in target.parents:
        raise ValueError("path outside benchmark/results")
    if target.suffix != ".json" or not target.is_file():
        raise FileNotFoundError(rel_path)
    return json.loads(target.read_text(encoding="utf-8"))


# ──────────────────────────────────────────────────────────────
# HTTP server
# ──────────────────────────────────────────────────────────────

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>API Sec Agent — Telemetry</title>
<style>
:root{
  --bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--border:#30363d;
  --fg:#c9d1d9;--fg2:#8b949e;--accent:#58a6ff;--green:#3fb950;
  --red:#f85149;--yellow:#d29922;--orange:#db6d28;--purple:#bc8cff;
  --radius:6px;--mono:'SFMono-Regular',Consolas,'Liberation Mono',Menlo,monospace;
}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--fg);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}

.shell{display:flex;min-height:100vh}
.sidebar{width:220px;background:var(--bg2);border-right:1px solid var(--border);padding:20px 0;flex-shrink:0;position:sticky;top:0;height:100vh;overflow-y:auto}
.sidebar h1{font-size:13px;text-transform:uppercase;letter-spacing:1.2px;color:var(--fg2);padding:0 20px;margin-bottom:16px}
.sidebar .nav-item{display:flex;align-items:center;gap:8px;padding:8px 20px;cursor:pointer;color:var(--fg2);transition:background .15s}
.sidebar .nav-item:hover{background:var(--bg3);color:var(--fg)}
.sidebar .nav-item.active{color:var(--accent);background:rgba(88,166,255,.08);border-right:2px solid var(--accent)}
.sidebar .nav-item .dot{width:6px;height:6px;border-radius:50%;background:currentColor;flex-shrink:0}
.main{flex:1;padding:28px 36px;max-width:1200px}

.tab-bar{display:flex;gap:0;border-bottom:1px solid var(--border);margin-bottom:24px}
.tab-btn{padding:10px 18px;cursor:pointer;color:var(--fg2);border-bottom:2px solid transparent;font-size:13px;font-weight:500;transition:all .15s}
.tab-btn:hover{color:var(--fg)}
.tab-btn.active{color:var(--accent);border-bottom-color:var(--accent)}

.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:16px;margin-bottom:28px}
.card{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:20px}
.card .label{font-size:12px;text-transform:uppercase;letter-spacing:.8px;color:var(--fg2);margin-bottom:6px}
.card .value{font-size:28px;font-weight:600;color:var(--fg)}

.table-wrap{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);overflow:hidden}
table{width:100%;border-collapse:collapse}
th{text-align:left;padding:10px 14px;font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--fg2);background:var(--bg3);border-bottom:1px solid var(--border);cursor:pointer;user-select:none;white-space:nowrap}
th:hover{color:var(--fg)}
th .sort-arrow{margin-left:4px;font-size:10px;opacity:.5}
th.sorted .sort-arrow{opacity:1;color:var(--accent)}
td{padding:10px 14px;border-bottom:1px solid var(--border);vertical-align:top;font-size:13px}
tr:last-child td{border-bottom:none}
tr.row:hover{background:rgba(88,166,255,.04)}
tr.expanded{background:rgba(88,166,255,.06)}

.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600;letter-spacing:.3px}
.badge-green{background:rgba(63,185,80,.15);color:var(--green)}
.badge-red{background:rgba(248,81,73,.15);color:var(--red)}
.badge-blue{background:rgba(88,166,255,.15);color:var(--accent)}
.badge-yellow{background:rgba(210,153,34,.15);color:var(--yellow)}
.badge-purple{background:rgba(188,140,255,.15);color:var(--purple)}
.badge-gray{background:var(--bg3);color:var(--fg2)}

.detail-panel{display:none;padding:12px 14px;background:var(--bg);border-top:1px solid var(--border);font-family:var(--mono);font-size:12px;line-height:1.6;max-height:600px;overflow-y:auto}
.detail-panel.open{display:block}
.detail-panel .field-label{color:var(--accent);font-weight:600;margin-bottom:4px;display:block}
.detail-panel pre{margin:4px 0 12px;padding:8px;background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);white-space:pre-wrap;word-break:break-all;max-height:300px;overflow-y:auto;font-size:11px}

.filters{display:flex;gap:12px;margin-bottom:16px;flex-wrap:wrap;align-items:center}
.filter-group{display:flex;align-items:center;gap:6px}
.filter-group label{font-size:12px;color:var(--fg2)}
.filter-group select{background:var(--bg3);color:var(--fg);border:1px solid var(--border);border-radius:var(--radius);padding:5px 10px;font-size:12px;cursor:pointer}
.filter-group select:focus{outline:none;border-color:var(--accent)}

.search-box{background:var(--bg3);color:var(--fg);border:1px solid var(--border);border-radius:var(--radius);padding:6px 12px;font-size:13px;width:260px}
.search-box:focus{outline:none;border-color:var(--accent)}

.empty{text-align:center;padding:40px;color:var(--fg2)}
.empty .icon{font-size:32px;margin-bottom:8px}

.ts{color:var(--fg2);font-size:12px;font-family:var(--mono)}
.err-text{color:var(--red);font-size:12px;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

.tc-card{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:10px 12px;margin:6px 0;font-size:12px}
.tc-card .tc-header{display:flex;align-items:center;gap:8px;margin-bottom:6px}
.tc-card .tc-method{font-weight:700;font-family:var(--mono)}
.tc-card .tc-url{color:var(--fg2);font-family:var(--mono);word-break:break-all}
.tc-card .tc-status{font-weight:600}
.tc-card .tc-args{margin-top:6px;padding:6px 8px;background:var(--bg);border:1px solid var(--border);border-radius:var(--radius);font-family:var(--mono);font-size:11px;white-space:pre-wrap;word-break:break-all;max-height:180px;overflow-y:auto;color:var(--fg2)}
.tc-card .tc-args.expanded{max-height:none}
.tc-card .tc-obs{margin-top:6px;padding:6px 8px;background:var(--bg);border:1px solid var(--border);border-radius:var(--radius);white-space:pre-wrap;word-break:break-all;max-height:120px;overflow-y:auto;font-family:var(--mono);font-size:11px;color:var(--fg2)}
.tc-card .tc-obs.expanded{max-height:none}
.tc-card .tc-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.tc-card .tc-chip{display:inline-flex;align-items:center;gap:4px;padding:2px 7px;border-radius:10px;font-size:10px;font-family:var(--mono);font-weight:600;background:var(--bg3);color:var(--fg2)}
.tc-card .tc-chip.auth-yes{background:rgba(63,185,80,.15);color:var(--green)}
.tc-card .tc-chip.auth-no{background:rgba(248,81,73,.15);color:var(--red)}
.args-section{margin-top:6px}
.args-section summary{cursor:pointer;font-size:11px;color:var(--accent);font-family:var(--mono);user-select:none}
.args-section summary:hover{text-decoration:underline}
.args-section pre{margin-top:4px;padding:6px 8px;background:var(--bg);border:1px solid var(--border);border-radius:var(--radius);white-space:pre-wrap;word-break:break-all;max-height:200px;overflow-y:auto;font-family:var(--mono);font-size:11px;color:var(--fg2)}
.args-section pre.expanded{max-height:none}

.breadcrumb{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:8px;font-size:11px;font-family:var(--mono)}
.breadcrumb .crumb{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:10px;background:var(--bg3);color:var(--fg2);font-weight:600;letter-spacing:.3px}
.breadcrumb .crumb.source{background:rgba(188,140,255,.15);color:var(--purple)}
.breadcrumb .crumb.turn{background:rgba(88,166,255,.15);color:var(--accent)}
.breadcrumb .crumb.finding{background:rgba(210,153,34,.15);color:var(--yellow)}
.breadcrumb .crumb.tool{background:rgba(63,185,80,.15);color:var(--green)}
.breadcrumb .crumb.status{background:rgba(63,185,80,.15);color:var(--green)}
.breadcrumb .crumb.status.err{background:rgba(248,81,73,.15);color:var(--red)}
.breadcrumb .sep{color:var(--border)}

.tc-stack{margin:6px 0}
.tc-stack .tc-index-nav{display:flex;align-items:center;gap:8px;margin:6px 0}
.tc-stack .tc-index-nav button{background:var(--bg3);color:var(--fg);border:1px solid var(--border);border-radius:var(--radius);padding:2px 10px;cursor:pointer;font-size:11px;transition:all .15s}
.tc-stack .tc-index-nav button:hover{border-color:var(--accent);color:var(--accent)}
.tc-stack .tc-index-nav .tc-pos{font-size:11px;color:var(--fg2);font-family:var(--mono)}
.tc-tabs{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0}
.tc-tab{background:var(--bg3);border:1px solid var(--border);border-radius:var(--radius);padding:3px 10px;font-size:11px;font-family:var(--mono);color:var(--fg2);cursor:pointer;transition:all .15s}
.tc-tab:hover{border-color:var(--accent);color:var(--accent)}
.tc-tab.active{background:rgba(88,166,255,.12);border-color:var(--accent);color:var(--accent);font-weight:600}
.tc-card{position:relative}
.tc-card .tc-num{position:absolute;top:-8px;left:-8px;width:22px;height:22px;border-radius:50%;background:var(--accent);color:#fff;font-size:11px;font-weight:700;display:flex;align-items:center;justify-content:center;font-family:var(--mono);box-shadow:0 0 0 3px var(--bg2)}

.msg-block{margin:8px 0;border-radius:var(--radius);overflow:hidden}
.msg-block .msg-header{padding:6px 10px;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;cursor:pointer;display:flex;align-items:center;gap:6px}
.msg-block .msg-header .arrow{font-size:10px;transition:transform .15s}
.msg-block .msg-header .arrow.open{transform:rotate(90deg)}
.msg-block.ai .msg-header{background:rgba(188,140,255,.12);color:var(--purple)}
.msg-block.human .msg-header{background:rgba(88,166,255,.12);color:var(--accent)}
.msg-block.system .msg-header{background:rgba(210,153,34,.12);color:var(--yellow)}
.msg-block.tool .msg-header{background:rgba(63,185,80,.12);color:var(--green)}
.msg-block .msg-body{display:none;padding:8px 10px;background:var(--bg);font-family:var(--mono);font-size:11px;white-space:pre-wrap;word-break:break-all;max-height:300px;overflow-y:auto;border-top:1px solid var(--border)}
.msg-block .msg-body.open{display:block;max-height:none}
.msg-block .msg-body.expanded{max-height:none}
.copy-btn{background:none;border:1px solid var(--border);border-radius:var(--radius);color:var(--fg2);font-size:10px;padding:1px 6px;cursor:pointer;transition:all .15s}
.copy-btn:hover{color:var(--accent);border-color:var(--accent)}
.copy-btn.copied{color:var(--green);border-color:var(--green)}
.msg-inline-tc{margin:6px 0 0;padding:6px 10px;background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius)}
.msg-inline-tc .tc-inline-label{font-size:10px;color:var(--fg2);text-transform:uppercase;letter-spacing:.5px;margin-bottom:4px}
.msg-inline-tc .tc-inline-row{display:flex;align-items:center;gap:6px;font-family:var(--mono);font-size:11px;margin:3px 0}
.toast{position:fixed;bottom:20px;right:20px;background:var(--green);color:#fff;padding:8px 16px;border-radius:var(--radius);font-size:12px;font-weight:600;z-index:9999;opacity:0;transform:translateY(10px);transition:all .3s;pointer-events:none}
.toast.show{opacity:1;transform:translateY(0)}

.trace-chain{display:flex;flex-direction:column;gap:12px;margin:16px 0}
.trace-node{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:12px 16px;position:relative}
.trace-node::before{content:'';position:absolute;left:20px;top:-12px;width:2px;height:12px;background:var(--border)}
.trace-node:first-child::before{display:none}
.trace-node .tn-phase{font-size:11px;text-transform:uppercase;letter-spacing:.5px;font-weight:600;margin-bottom:6px}
.trace-node .tn-detail{font-size:12px;color:var(--fg2);line-height:1.6}
.trace-node .tn-detail strong{color:var(--fg)}

.attack-trace{margin:20px 0}
.attack-trace h3{font-size:14px;color:var(--red);margin-bottom:12px;display:flex;align-items:center;gap:8px}
.attack-trace .step{display:flex;gap:12px;margin-bottom:16px;align-items:flex-start}
.attack-trace .step-num{width:28px;height:28px;border-radius:50%;background:var(--red);color:#fff;display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;flex-shrink:0}
.attack-trace .step-content{flex:1;background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:10px 14px}
.attack-trace .step-content .sc-method{font-family:var(--mono);font-weight:700;font-size:13px}
.attack-trace .step-content .sc-url{font-family:var(--mono);color:var(--fg2);font-size:12px;word-break:break-all}
.attack-trace .step-content .sc-status{display:inline-block;margin-left:8px;padding:1px 6px;border-radius:8px;font-size:11px;font-weight:600}
.attack-trace .step-content .sc-desc{margin-top:4px;font-size:12px;color:var(--fg2)}

.trace-finding{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);margin:12px 0;overflow:hidden}
.trace-finding-header{padding:10px 14px;display:flex;align-items:center;gap:10px;cursor:pointer;background:var(--bg3);border-bottom:1px solid var(--border)}
.trace-finding-header .arrow{font-size:10px;transition:transform .15s}
.trace-finding-header .arrow.open{transform:rotate(90deg)}
.trace-finding-header .finding-label{font-weight:600;font-size:13px;color:var(--accent)}
.trace-finding-header .finding-meta{font-size:11px;color:var(--fg2)}
.trace-finding-body{display:none;padding:12px 14px}
.trace-finding-body.open{display:block}
.trace-step{position:relative;padding-left:24px;margin-bottom:16px}
.trace-step::before{content:'';position:absolute;left:8px;top:0;bottom:-16px;width:2px;background:var(--border)}
.trace-step:last-child::before{bottom:0}
.trace-step::after{content:'';position:absolute;left:4px;top:6px;width:10px;height:10px;border-radius:50%;border:2px solid var(--border);background:var(--bg2);z-index:1}
.trace-step.phase-command::after{border-color:var(--purple);background:rgba(188,140,255,.3)}
.trace-step.phase-tool_call::after{border-color:var(--accent);background:rgba(88,166,255,.3)}
.trace-step.phase-observe::after{border-color:var(--green);background:rgba(63,185,80,.3)}
.trace-step.phase-verdict::after{border-color:var(--red);background:rgba(248,81,73,.3)}
.trace-step .step-header{font-size:11px;text-transform:uppercase;letter-spacing:.5px;font-weight:600;margin-bottom:4px}
.trace-step .step-body{font-size:12px;color:var(--fg2);line-height:1.6;white-space:pre-wrap;word-break:break-all}
.trace-step .step-body.collapsed{max-height:80px;overflow:hidden;position:relative}
.trace-step .step-body.collapsed::after{content:'';position:absolute;bottom:0;left:0;right:0;height:24px;background:linear-gradient(transparent,var(--bg2))}

.controls-bar{display:flex;gap:8px;margin-bottom:12px;align-items:center}
.controls-bar button{background:var(--bg3);color:var(--fg);border:1px solid var(--border);border-radius:var(--radius);padding:5px 12px;font-size:12px;cursor:pointer;transition:all .15s}
.controls-bar button:hover{border-color:var(--accent);color:var(--accent)}
.controls-bar button.active{border-color:var(--accent);color:var(--accent);background:rgba(88,166,255,.08)}

.nav-ctrl{display:flex;gap:6px;align-items:center;font-size:12px;color:var(--fg2)}
.nav-ctrl button{background:var(--bg3);color:var(--fg);border:1px solid var(--border);border-radius:var(--radius);padding:3px 8px;cursor:pointer;font-size:11px;transition:all .15s}
.nav-ctrl button:hover{border-color:var(--accent);color:var(--accent)}

.upload-zone{border:1.5px dashed var(--border);border-radius:var(--radius);padding:28px;text-align:center;cursor:pointer;color:var(--fg2);margin-bottom:20px;transition:all .15s;background:var(--bg2)}
.upload-zone:hover{border-color:var(--accent);color:var(--fg)}
.upload-zone .upload-sub{font-size:12px;margin-top:4px}
body.dragging::after{content:'Drop JSON to visualize';position:fixed;inset:16px;border:2px dashed var(--accent);border-radius:12px;background:rgba(13,17,23,.9);display:flex;align-items:center;justify-content:center;font-size:20px;font-weight:600;color:var(--accent);z-index:9998;pointer-events:none}
.bench-file{display:flex;align-items:center;gap:10px;padding:10px 14px;background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);margin-bottom:8px;cursor:pointer;font-family:var(--mono);font-size:12px}
.bench-file:hover{border-color:var(--accent)}
.bench-file .bf-name{color:var(--fg);font-weight:600}
.bench-file .bf-meta{margin-left:auto;color:var(--fg2);font-size:11px;white-space:nowrap}
.bench-scroll{overflow-x:auto;margin-bottom:8px}
.bench-scroll table{min-width:560px}
.bench-title{font-size:13px;text-transform:uppercase;letter-spacing:.6px;color:var(--fg2);margin:22px 0 8px}
.bench-title .count{color:var(--fg2);opacity:.7;text-transform:none;letter-spacing:0;font-family:var(--mono);font-size:11px}
.bench-pill{background:var(--bg3);color:var(--fg);border:1px solid var(--border);border-radius:10px;padding:3px 10px;font-size:12px;cursor:pointer;transition:all .15s}
.bench-pill:hover{border-color:var(--accent);color:var(--accent)}
.bench-pill.active{border-color:var(--accent);color:var(--accent);background:rgba(88,166,255,.08);font-weight:600}
</style>
</head>
<body>
<div class="shell">
  <nav class="sidebar">
    <h1>Telemetry</h1>
    <div class="nav-item active" data-tab="overview">
      <span class="dot"></span> Overview
    </div>
    <div class="nav-item" data-tab="trace">
      <span class="dot"></span> Traces
    </div>
    <div class="nav-item" data-tab="benchmark">
      <span class="dot"></span> Benchmark
    </div>
    <div id="nav-sources"></div>
  </nav>
  <div class="main">
    <div id="content"></div>
  </div>
</div>
<div class="toast" id="toast"></div>

<script>
let DATA = {};
let CONFIG = {};
let activeTab = 'overview';
let sortState = {};
let filterState = {};
let searchText = {};
let BENCH_FILES = [];
let benchData = null;
let benchName = '';
let benchSearch = '';
let benchClassFilter = '__all__';
let benchSort = {};

function parseArgs(args) {
  if (!args) return {};
  if (args.method || args.url || args.authenticated !== undefined) return args;
  const raw = args.raw;
  if (!raw || typeof raw !== 'string') return args;
  let data = {};
  try { data = JSON.parse(raw); } catch(e) {
    try {
      const fn = new Function('return (' + raw + ')');
      data = fn();
    } catch(e2) {
      try {
        data = JSON.parse(raw.replace(/'/g, '"'));
      } catch(e3) { data = raw; }
    }
  }
  if (typeof data === 'object' && data !== null) {
    return { raw: raw, method: data.method, url: data.url, authenticated: data.authenticated, body: data.body, headers: data.headers, key: data.key, new_id: data.new_id };
  }
  return { raw: raw };
}

function dedupeRows(rows) {
  const seen = new Set();
  const out = [];
  for (const r of rows) {
    const key = JSON.stringify({ source: r.source, turn: r.turn, timestamp: r.timestamp, phase: r.phase, tool: r.tool, observation: r.observation, args: r.args });
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
  }
  return out;
}

async function loadAll() {
  const resp = await fetch('/api/telemetry');
  const payload = await resp.json();
  DATA = payload.data;
  CONFIG = payload.config;
  DATA._stats = payload._stats;
  for (const srcId of Object.keys(DATA)) {
    if (srcId === '_stats') continue;
    DATA[srcId] = dedupeRows(DATA[srcId]);
  }
  renderNav();
  switchTab('overview');
  handleHash();
  loadBenchFiles();
}

function renderNav() {
  const el = document.getElementById('nav-sources');
  el.innerHTML = '';
  for (const [id, cfg] of Object.entries(CONFIG)) {
    const div = document.createElement('div');
    div.className = 'nav-item';
    div.dataset.tab = id;
    div.innerHTML = '<span class="dot"></span> ' + cfg.label;
    div.onclick = () => switchTab(id);
    el.appendChild(div);
  }
  // Static items (Overview / Traces / Benchmark) have no inline handler in
  // the markup — wire every nav item by its data-tab.
  document.querySelectorAll('.nav-item[data-tab]').forEach(n => {
    n.onclick = () => switchTab(n.dataset.tab);
  });
}

function switchTab(tab) {
  activeTab = tab;
  document.querySelectorAll('.nav-item').forEach(n => {
    n.classList.toggle('active', n.dataset.tab === tab);
  });
  render();
}

function render() {
  const el = document.getElementById('content');
  if (activeTab === 'overview') renderOverview(el);
  else if (activeTab === 'trace') renderTrace(el);
  else if (activeTab === 'benchmark') renderBenchmark(el);
  else renderSource(el, activeTab);
}

function renderOverview(el) {
  let html = '<h2 style="margin-bottom:20px">Overview</h2><div class="cards">';
  let total = 0;
  for (const [id, info] of Object.entries(DATA._stats || {})) {
    total += info.count;
    html += '<div class="card"><div class="label">' + info.label + '</div><div class="value">' + info.count + '</div></div>';
  }
  html += '<div class="card"><div class="label">Total Records</div><div class="value">' + total + '</div></div>';
  html += '</div>';
  html += '<h3 style="margin:20px 0 12px;color:var(--fg2);font-size:13px;text-transform:uppercase;letter-spacing:.8px">Recent Activity</h3>';
  let allRows = [];
  for (const [id, cfg] of Object.entries(CONFIG)) {
    const rows = DATA[id] || [];
    for (const row of rows.slice(-5)) {
      allRows.push(Object.assign({_source: cfg.label, _srcId: id}, row));
    }
  }
  allRows.sort((a, b) => (b.timestamp || '').localeCompare(a.timestamp || ''));
  allRows = allRows.slice(0, 15);
  if (allRows.length === 0) {
    html += '<div class="empty"><div class="icon">&#128269;</div>No data yet</div>';
  } else {
    html += '<div class="table-wrap"><table><tr><th>Time</th><th>Source</th><th>Details</th></tr>';
    for (const row of allRows) {
      const ts = fmtTs(row.timestamp);
      const badge = sourceBadge(row._source);
      const detail = row.source || row.status || '';
      html += '<tr class="row"><td class="ts">' + ts + '</td><td>' + badge + '</td><td>' + esc(detail) + '</td></tr>';
    }
    html += '</table></div>';
  }
  el.innerHTML = html;
}

function renderSource(el, srcId) {
  const cfg = CONFIG[srcId];
  const rows = DATA[srcId] || [];
  if (!cfg) { el.innerHTML = '<div class="empty">Unknown source</div>'; return; }
  let filtered = rows;
  const filters = filterState[srcId] || {};
  for (const [col, val] of Object.entries(filters)) {
    if (val === '__all__') continue;
    filtered = filtered.filter(r => String(_get(r, col)) === val);
  }
  const q = (searchText[srcId] || '').toLowerCase();
  if (q) filtered = filtered.filter(r => JSON.stringify(r).toLowerCase().includes(q));
  const sort = sortState[srcId] || {};
  const defaultSort = cfg.sort_default || '';
  const sortKey = sort.key || defaultSort.replace(/^-/, '');
  const sortAsc = sort.asc ?? !defaultSort.startsWith('-');
  if (sortKey) {
    filtered.sort((a, b) => {
      let va = _get(a, sortKey), vb = _get(b, sortKey);
      if (va == null) va = '';
      if (vb == null) vb = '';
      if (typeof va === 'boolean') { va = va ? 1 : 0; vb = vb ? 1 : 0; }
      return sortAsc ? String(va).localeCompare(String(vb), undefined, {numeric: true}) : String(vb).localeCompare(String(va), undefined, {numeric: true});
    });
  }
  let html = '<h2 style="margin-bottom:16px">' + cfg.label + '</h2>';
  html += '<div class="controls-bar">';
  html += '<input class="search-box" type="text" placeholder="Search..." value="' + esc(q) + '" oninput="onSearch(\'' + srcId + '\', this.value)">';
  html += '<button onclick="expandAllRows(\'' + srcId + '\')">Expand All</button>';
  html += '<button onclick="collapseAllRows(\'' + srcId + '\')">Collapse All</button>';
  html += '</div>';
  html += '<div class="filters">';
  for (const colKey of (cfg.filters || [])) {
    const col = cfg.columns.find(c => c.key === colKey);
    if (!col) continue;
    const vals = [...new Set(rows.map(r => String(_get(r, colKey) ?? '')).filter(Boolean))].sort();
    html += '<div class="filter-group"><label>' + col.label + ':</label><select onchange="onFilter(\'' + srcId + '\',\'' + colKey + '\',this.value)">';
    html += '<option value="__all__">All</option>';
    for (const v of vals) {
      const sel = (filters[colKey] === v) ? 'selected' : '';
      html += '<option value="' + esc(v) + '" ' + sel + '>' + esc(v) + '</option>';
    }
    html += '</select></div>';
  }
  html += '</div>';
  if (filtered.length === 0) {
    html += '<div class="empty"><div class="icon">&#128269;</div>No matching records</div>';
  } else {
    html += '<div class="table-wrap"><table>';
    html += '<tr>';
    for (const col of cfg.columns) {
      const isSorted = sortKey === col.key;
      const arrow = isSorted ? (sortAsc ? '&#9650;' : '&#9660;') : '&#9660;';
      const cls = isSorted ? 'class="sorted"' : '';
      html += '<th ' + cls + ' onclick="onSort(\'' + srcId + '\',\'' + col.key + '\')">' + col.label + ' <span class="sort-arrow">' + arrow + '</span></th>';
    }
    html += '</tr>';
    for (let i = 0; i < filtered.length; i++) {
      const row = filtered[i];
      const rowId = srcId + '-' + i;
      html += '<tr class="row" onclick="toggleDetail(\'' + rowId + '\')" style="cursor:pointer">';
      for (const col of cfg.columns) {
        html += '<td>' + renderCell(col, _get(row, col.key)) + '</td>';
      }
      html += '</tr>';
      if (cfg.expand_fields && cfg.expand_fields.length > 0) {
        html += '<tr><td colspan="' + cfg.columns.length + '" style="padding:0"><div class="detail-panel" id="det-' + rowId + '">';
        html += renderExpandPanel(row, srcId);
        html += '</div></td></tr>';
      }
    }
    html += '</table></div>';
  }
  html += '<div style="margin-top:12px;font-size:12px;color:var(--fg2)">' + filtered.length + ' / ' + rows.length + ' records</div>';
  el.innerHTML = html;
}

function renderExpandPanel(row, srcId) {
  if (srcId === 'llm') return renderLLMExpand(row);
  if (srcId === 'verify_loop') return renderVerifyLoopExpand(row);
  if (srcId === 'discovery') return renderDiscoveryExpand(row);
  return renderGenericExpand(row);
}

function renderLLMExpand(row) {
  let html = '';
  const src = row.source || '';
  if (src === 'verify.model' || src === 'verify.loop') {
    const tcs = (row.tool_calls || []).map(tc => {
      const parsed = parseArgs(tc.args);
      return Object.assign({}, tc, { parsed_args: parsed });
    });
    html += renderBreadcrumb(row, tcs);
    if (tcs.length) html += renderToolCallsSection(tcs);
    html += renderMessageBlock('system', 'System Prompt', row.system_prompt, null, false);
    html += renderMessageBlock('human', 'Human Prompt', row.human_prompt, null, false);
    html += renderMessageBlock('ai', 'AI Response', row.raw_response, tcs, false);
    if (row.canonical_output) html += renderMessageBlock('ai', 'Canonical Output', row.canonical_output, null, true);
    if (row.error) html += '<div style="margin:8px 0"><span style="color:var(--red);font-weight:600">Error:</span> ' + esc(row.error) + '</div>';
  } else {
    html += renderGenericExpand(row);
  }
  return html;
}

function renderBreadcrumb(row, tcs) {
  let html = '<div class="breadcrumb">';
  html += '<span class="crumb source">' + esc(row.source || 'llm') + '</span>';
  html += '<span class="sep">/</span>';
  html += '<span class="crumb turn">Turn ' + (row.turn != null ? row.turn : '?') + '</span>';
  if (row.parsed_ok !== undefined) {
    html += '<span class="sep">/</span>';
    const cls = row.parsed_ok ? 'status' : 'status err';
    html += '<span class="crumb ' + cls + '">' + (row.parsed_ok ? 'Parsed OK' : 'Parse Fail') + '</span>';
  }
  if (tcs && tcs.length) {
    html += '<span class="sep">/</span>';
    html += '<span class="crumb tool">' + tcs.length + ' tool call' + (tcs.length > 1 ? 's' : '') + '</span>';
  }
  html += '</div>';
  return html;
}

function renderVerifyLoopExpand(row) {
  let html = '';
  const phase = row.phase || '';
  if (phase === 'command') {
    html += '<div style="margin-bottom:8px"><strong style="color:var(--purple)">Model Call</strong> — turn ' + (row.turn || '?') + '</div>';
    if (row.observation) html += '<pre>' + esc(row.observation) + '</pre>';
  } else if (phase === 'tool_call') {
    const parsed = parseArgs(row.args);
    html += '<div class="breadcrumb">';
    html += '<span class="crumb finding">' + esc(row.finding_id || 'unknown') + '</span>';
    html += '<span class="sep">/</span>';
    html += '<span class="crumb turn">turn ' + (row.turn || '?') + '</span>';
    html += '<span class="sep">/</span>';
    html += '<span class="crumb tool">' + esc(row.tool || 'tool') + '</span>';
    html += '</div>';
    html += renderToolCallCard(Object.assign({}, row, { parsed_args: parsed }));
  } else if (phase === 'observe') {
    html += '<div style="margin-bottom:8px"><strong style="color:var(--green)">Observation</strong>';
    if (row.ms != null) html += ' <span style="color:var(--fg2)">(' + row.ms + 'ms)</span>';
    html += '</div>';
    if (row.observation) html += '<pre>' + esc(row.observation) + '</pre>';
  } else if (phase === 'verdict') {
    html += '<div style="margin-bottom:8px"><strong style="color:var(--red)">Verdict</strong></div>';
    if (row.observation) html += '<pre>' + esc(row.observation) + '</pre>';
  } else if (phase === 'finished') {
    html += '<div style="margin-bottom:8px"><strong style="color:var(--accent)">Finished</strong></div>';
    if (row.observation) html += '<pre>' + esc(row.observation) + '</pre>';
    const ex = row.extra || {};
    if (ex.rationale) html += '<div style="margin-top:8px"><strong>Rationale:</strong> ' + esc(ex.rationale) + '</div>';
    if (ex.evidence) html += '<div style="margin-top:8px"><strong>Evidence:</strong> ' + esc(ex.evidence) + '</div>';
  } else {
    html += renderGenericExpand(row);
  }
  return html;
}

function renderDiscoveryExpand(row) {
  let html = '';
  if (row.discovered_endpoints && row.discovered_endpoints.length) {
    html += '<span class="field-label">Discovered Endpoints (' + row.discovered_endpoints.length + ')</span>';
    html += '<div style="margin:4px 0">';
    for (const ep of row.discovered_endpoints) {
      const method = ep.method || 'GET';
      const mc = method.toLowerCase();
      const bc = {get:'badge-green',post:'badge-yellow',put:'badge-orange',delete:'badge-red'}[mc] || 'badge-gray';
      html += '<div style="margin:3px 0;display:flex;align-items:center;gap:6px">';
      html += '<span class="badge ' + bc + '">' + esc(method) + '</span>';
      html += '<span style="font-family:var(--mono);font-size:11px">' + esc(ep.url || '') + '</span>';
      if (ep.purpose) html += '<span style="color:var(--fg2);font-size:11px">— ' + esc(ep.purpose) + '</span>';
      html += '</div>';
    }
    html += '</div>';
  }
  return html;
}

function renderGenericExpand(row) {
  let html = '';
  const skip = ['timestamp', 'source', 'phase', 'finding_id', 'tool', 'status', 'ms', 'turn', 'parsed_ok'];
  for (const [k, v] of Object.entries(row)) {
    if (skip.includes(k) || v === undefined || v === null || v === '') continue;
    html += '<span class="field-label">' + esc(k) + '</span>';
    html += typeof v === 'object' ? '<pre>' + esc(JSON.stringify(v, null, 2)) + '</pre>' : '<pre>' + esc(String(v)) + '</pre>';
  }
  return html;
}

function renderToolCallsSection(toolCalls) {
  if (!toolCalls || !toolCalls.length) return '';
  const containerId = 'tcstack-' + Math.random().toString(36).slice(2, 8);
  let html = '<div class="tc-stack" id="' + containerId + '">';
  html += '<span class="field-label">Tool Calls (' + toolCalls.length + ')</span>';
  if (toolCalls.length > 1) {
    html += '<div class="tc-tabs">';
    for (let i = 0; i < toolCalls.length; i++) {
      const pa = toolCalls[i].parsed_args || parseArgs(toolCalls[i].args || {});
      const tabLabel = pa.method ? pa.method : (toolCalls[i].tool || toolCalls[i].name || ('#' + (i + 1)));
      html += '<span class="tc-tab' + (i === 0 ? ' active' : '') + '" onclick="showToolCall(\'' + containerId + '\',' + i + ')">' + esc(tabLabel) + '</span>';
    }
    html += '</div>';
  }
  html += '<div class="tc-panels">';
  for (let i = 0; i < toolCalls.length; i++) {
    const disp = i === 0 ? '' : ' style="display:none"';
    html += '<div class="tc-panel" id="' + containerId + '-p' + i + '"' + disp + '>';
    html += renderToolCallCard(toolCalls[i], i, toolCalls.length);
    html += '</div>';
  }
  html += '</div>';
  html += '</div>';
  return html;
}

function showToolCall(containerId, idx) {
  const stack = document.getElementById(containerId);
  if (!stack) return;
  stack.querySelectorAll('.tc-tab').forEach((t, i) => t.classList.toggle('active', i === idx));
  stack.querySelectorAll('.tc-panel').forEach((p, i) => {
    p.style.display = i === idx ? '' : 'none';
  });
}

function renderToolCallCard(tc, idx, total) {
  const tool = tc.tool || tc.name || 'unknown';
  const pa = tc.parsed_args || parseArgs(tc.args || {});
  const obs = tc.observation || '';
  const method = pa.method || '';
  const url = pa.url || '';
  let html = '<div class="tc-card">';
  if (total > 1) html += '<div class="tc-num">' + (idx + 1) + '</div>';
  html += '<div class="tc-header">';
  if (method) {
    const mc = String(method).toLowerCase();
    const bc = {get:'badge-green',post:'badge-yellow',put:'badge-orange',delete:'badge-red'}[mc] || 'badge-gray';
    html += '<span class="badge ' + bc + ' tc-method">' + esc(method) + '</span>';
  } else {
    html += '<span class="badge badge-purple tc-method">' + esc(tool) + '</span>';
  }
  if (url) html += '<span class="tc-url">' + esc(url) + '</span>';
  html += '</div>';
  html += '<div class="tc-chips">';
  if (pa.authenticated !== undefined) {
    const cls = pa.authenticated ? 'auth-yes' : 'auth-no';
    html += '<span class="tc-chip ' + cls + '">' + (pa.authenticated ? 'Authenticated' : 'No-Auth') + '</span>';
  }
  if (pa.key) html += '<span class="tc-chip">key: ' + esc(pa.key) + '</span>';
  if (pa.new_id) html += '<span class="tc-chip">new_id: ' + esc(pa.new_id) + '</span>';
  if (pa.method) html += '<span class="tc-chip">tool: ' + esc(tool) + '</span>';
  html += '</div>';
  if (pa.body) {
    html += '<div class="args-section"><details><summary>Request body</summary><pre>' + esc(typeof pa.body === 'object' ? JSON.stringify(pa.body, null, 2) : String(pa.body)) + '</pre></details></div>';
  }
  if (pa.headers) {
    html += '<div class="args-section"><details><summary>Headers</summary><pre>' + esc(typeof pa.headers === 'object' ? JSON.stringify(pa.headers, null, 2) : String(pa.headers)) + '</pre></details></div>';
  }
  if (pa.raw) {
    html += '<div class="args-section"><details><summary>Raw args</summary><pre>' + esc(pa.raw) + '</pre></details></div>';
  }
  if (!pa.method && !pa.url && Object.keys(pa).length <= 1 && pa.raw) {
    html += '<div class="tc-args">' + esc(pa.raw) + '</div>';
  }
  if (obs) {
    const statusMatch = String(obs).match(/status=(\d{3})/);
    if (statusMatch) {
      const code = parseInt(statusMatch[1]);
      const sc = code < 400 ? 'badge-green' : code < 500 ? 'badge-yellow' : 'badge-red';
      html += '<div style="margin-top:4px"><span class="badge ' + sc + ' tc-status">HTTP ' + statusMatch[1] + '</span></div>';
    }
    html += '<div class="tc-obs">' + esc(obs) + '</div>';
  }
  html += '</div>';
  return html;
}

function renderMessageBlock(role, label, content, toolCalls, collapsed) {
  if (!content) return '';
  const id = 'msg-' + Math.random().toString(36).slice(2, 8);
  const roleClass = role === 'ai' ? 'ai' : role === 'human' ? 'human' : role === 'system' ? 'system' : 'tool';
  const preview = String(content).slice(0, 120).replace(/\n/g, ' ');
  let html = '<div class="msg-block ' + roleClass + '">';
  html += '<div class="msg-header" onclick="toggleMsg(\'' + id + '\')">';
  html += '<span class="arrow' + (collapsed ? '' : ' open') + '" id="arrow-' + id + '">&#9654;</span> ';
  html += '<strong>' + esc(label) + '</strong>';
  html += ' <span style="opacity:.6;font-size:10px">' + esc(preview) + (content.length > 120 ? '...' : '') + '</span>';
  html += '</div>';
  const bodyCls = collapsed ? 'msg-body' : 'msg-body open';
  html += '<div class="' + bodyCls + '" id="body-' + id + '">' + esc(String(content));
  if (toolCalls && toolCalls.length) {
    html += '<div class="msg-inline-tc"><div class="tc-inline-label">Tool Requests (' + toolCalls.length + ')</div>';
    for (const tc of toolCalls) {
      const pa = tc.parsed_args || parseArgs(tc.args || {});
      html += '<div class="tc-inline-row">';
      if (pa.method) {
        const mc = String(pa.method).toLowerCase();
        const bc = {get:'badge-green',post:'badge-yellow',put:'badge-orange',delete:'badge-red'}[mc] || 'badge-gray';
        html += '<span class="badge ' + bc + '">' + esc(pa.method) + '</span>';
      } else {
        html += '<span class="badge badge-purple">' + esc(tc.tool || tc.name || '?') + '</span>';
      }
      if (pa.url) html += '<span style="font-family:var(--mono);font-size:11px;color:var(--fg2)">' + esc(pa.url) + '</span>';
      html += '</div>';
    }
    html += '</div>';
  }
  html += '</div></div>';
  return html;
}

function renderTrace(el) {
  const loopRows = DATA.verify_loop || [];
  const llmRows = DATA.llm || [];
  const findings = {};
  for (const r of loopRows) {
    const fid = r.finding_id || 'unknown';
    if (!findings[fid]) findings[fid] = [];
    findings[fid].push(r);
  }
  for (const fid of Object.keys(findings)) {
    findings[fid].sort((a, b) => (a.timestamp || '').localeCompare(b.timestamp || ''));
  }
  const llmByTurn = {};
  for (const r of llmRows) {
    const src = r.source || '';
    const turn = r.turn || 0;
    const key = src + '-' + turn;
    if (!llmByTurn[key]) llmByTurn[key] = [];
    llmByTurn[key].push(r);
  }
  let html = '<h2 style="margin-bottom:16px">Verification Traces</h2>';
  html += '<div class="controls-bar">';
  html += '<button onclick="expandAllFindings()">Expand All</button>';
  html += '<button onclick="collapseAllFindings()">Collapse All</button>';
  html += '</div>';
  const fidKeys = Object.keys(findings).sort();
  if (fidKeys.length === 0 && llmRows.length === 0) {
    html += '<div class="empty"><div class="icon">&#128269;</div>No trace data yet</div>';
  }
  for (const fid of fidKeys) {
    const steps = findings[fid];
    html += '<div class="trace-finding">';
    html += '<div class="trace-finding-header" onclick="toggleFinding(this)">';
    html += '<span class="arrow">&#9654;</span>';
    html += '<span class="finding-label">' + esc(fid) + '</span>';
    html += '<span class="finding-meta">' + steps.length + ' phases</span>';
    html += '</div>';
    html += '<div class="trace-finding-body">';
    for (const step of steps) {
      const phase = step.phase || 'unknown';
      const cls = ['command','tool_call','observe','verdict'].includes(phase) ? 'phase-' + phase : '';
      html += '<div class="trace-step ' + cls + '">';
      html += '<div class="step-header" style="color:' + {command:'var(--purple)',tool_call:'var(--accent)',observe:'var(--green)',verdict:'var(--red)'}[phase] + '">';
      html += esc(phase.toUpperCase());
      if (step.turn) html += ' <span style="opacity:.6">turn ' + step.turn + '</span>';
      if (step.ms) html += ' <span style="opacity:.6">(' + step.ms + 'ms)</span>';
      html += '</div>';
      if (step.tool) html += '<div class="step-body" style="color:var(--fg2)">tool: <strong>' + esc(step.tool) + '</strong></div>';
      if (step.args && phase === 'tool_call') {
        const pa = parseArgs(step.args);
        if (pa.method || pa.url) html += '<div class="step-body">' + esc(pa.method || '') + ' ' + esc(pa.url || '') + '</div>';
        else if (pa.raw) html += '<div class="step-body collapsed" onclick="this.classList.toggle(\'collapsed\')">' + esc(pa.raw) + '</div>';
      }
      if (step.observation) html += '<div class="step-body collapsed" onclick="this.classList.toggle(\'collapsed\')">' + esc(step.observation) + '</div>';
      html += '</div>';
    }
    html += '</div></div>';
  }
  if (llmRows.length) {
    const lkeys = Object.keys(llmByTurn).sort((a, b) => {
      const [sa, na] = a.split('-'); const [sb, nb] = b.split('-');
      return na.localeCompare(nb, undefined, {numeric: true});
    });
    if (lkeys.length && fidKeys.length === 0) {
      html += '<div class="trace-finding">';
      html += '<div class="trace-finding-header" onclick="toggleFinding(this)">';
      html += '<span class="arrow">&#9654;</span>';
      html += '<span class="finding-label">LLM Turns</span>';
      html += '<span class="finding-meta">' + llmRows.length + ' records</span>';
      html += '</div>';
      html += '<div class="trace-finding-body">';
      for (const k of lkeys) {
        for (const r of llmByTurn[k]) {
          const src = r.source || 'model';
          html += '<div class="trace-step phase-command">';
          html += '<div class="step-header" style="color:var(--purple)">' + esc(src) + ' <span style="opacity:.6">turn ' + (r.turn || '?') + '</span></div>';
          if (r.tool_calls && r.tool_calls.length) {
            for (const tc of r.tool_calls) {
              const pa = parseArgs(tc.args);
              html += '<div class="step-body">';
              if (pa.method) html += esc(pa.method) + ' ' + esc(pa.url || '');
              else if (pa.raw) html += esc(pa.raw);
              else html += esc(tc.name || tc.tool || '');
              html += '</div>';
            }
          }
          if (r.raw_response) html += '<div class="step-body collapsed" onclick="this.classList.toggle(\'collapsed\')">' + esc(r.raw_response) + '</div>';
          if (r.system_prompt) html += '<div class="step-body collapsed" onclick="this.classList.toggle(\'collapsed\')" style="font-size:10px;color:var(--fg2)">System: ' + esc(r.system_prompt.slice(0, 300)) + '</div>';
          html += '</div>';
        }
      }
      html += '</div></div>';
    }
  }
  el.innerHTML = html;
}

function renderAttackTrace() {
  const llmRows = DATA.llm || [];
  const confirmed = llmRows.filter(r => r.source === 'verify.fallback_verdict' || r.source === 'verify.verdict');
  if (!confirmed.length) return '';
  let html = '';
  for (const row of confirmed) {
    const obs = row.observation || '';
    if (!obs.includes('confirmed')) continue;
    const toolCalls = row.tool_calls || [];
    if (!toolCalls.length) continue;
    html += '<div class="attack-trace">';
    html += '<h3>&#9888; Confirmed Vulnerability — Attack Trace</h3>';
    for (let i = 0; i < toolCalls.length; i++) {
      const tc = toolCalls[i];
      const pa = parseArgs(tc.args);
      const method = pa.method || 'GET';
      const mc = method.toLowerCase();
      const bc = {get:'badge-green',post:'badge-yellow',put:'badge-orange',delete:'badge-red'}[mc] || 'badge-gray';
      const statusMatch = (tc.observation || '').match(/status=(\d{3})/);
      const status = statusMatch ? statusMatch[1] : '?';
      const sc = statusMatch ? (parseInt(status) < 400 ? 'badge-green' : 'badge-yellow') : 'badge-gray';
      html += '<div class="step">';
      html += '<div class="step-num">' + (i + 1) + '</div>';
      html += '<div class="step-content">';
      html += '<div><span class="badge ' + bc + '" style="font-family:var(--mono)">' + esc(method) + '</span> ';
      html += '<span class="sc-url">' + esc(pa.url || '') + '</span>';
      html += '<span class="badge ' + sc + ' sc-status">HTTP ' + status + '</span></div>';
      if (pa.authenticated !== undefined) html += '<div class="sc-desc">Auth: ' + (pa.authenticated ? 'Yes' : 'No') + '</div>';
      if (tc.observation) html += '<div class="sc-desc" style="margin-top:4px;font-family:var(--mono);font-size:11px;white-space:pre-wrap;max-height:100px;overflow-y:auto">' + esc(tc.observation) + '</div>';
      html += '</div></div>';
    }
    html += '</div>';
  }
  return html;
}

function renderCell(col, val) {
  if (val === null || val === undefined) return '<span style="color:var(--fg2)">&mdash;</span>';
  switch (col.type) {
    case 'datetime': return '<span class="ts">' + fmtTs(val) + '</span>';
    case 'status':
      if (val === true || val === 'true') return '<span class="badge badge-green">OK</span>';
      if (val === false || val === 'false') return '<span class="badge badge-red">FAIL</span>';
      return '<span class="badge badge-gray">' + esc(String(val)) + '</span>';
    case 'badge': return '<span class="badge ' + badgeClass(String(val)) + '">' + esc(String(val)) + '</span>';
    case 'count': return '<span style="font-weight:600">' + (Array.isArray(val) ? val.length : (val ?? 0)) + '</span>';
    default: { const s = String(val); return s.length > 80 ? '<span title="' + esc(s) + '">' + esc(s.slice(0, 80)) + '&hellip;</span>' : esc(s); }
  }
}

function _get(obj, key) {
  for (const p of key.split('.')) { if (obj == null) return undefined; obj = obj[p]; }
  return obj;
}

function esc(s) {
  const d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}

function fmtTs(ts) {
  if (!ts) return '&mdash;';
  try { const d = new Date(ts); return d.toLocaleString('en-GB', {hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}); } catch(e) { return ts; }
}

function sourceBadge(label) {
  const l = label.toLowerCase();
  if (l.includes('llm')) return '<span class="badge badge-purple">LLM</span>';
  if (l.includes('discover')) return '<span class="badge badge-blue">Discovery</span>';
  return '<span class="badge badge-gray">' + esc(label) + '</span>';
}

function badgeClass(val) {
  const v = val.toLowerCase();
  if (['get','post','put','delete','patch'].includes(v)) return {get:'badge-green',post:'badge-yellow',put:'badge-orange',delete:'badge-red',patch:'badge-purple'}[v] || 'badge-gray';
  if (v.includes('error') || v.includes('fail')) return 'badge-red';
  if (v.includes('ok') || v.includes('success') || v.includes('sequencing')) return 'badge-green';
  return 'badge-blue';
}

function toggleDetail(rowId) {
  const el = document.getElementById('det-' + rowId);
  if (!el) return;
  el.classList.toggle('open');
  const row = el.closest('tr.row');
  if (row) row.classList.toggle('expanded');
}

function toggleMsg(id) {
  const body = document.getElementById('body-' + id);
  const arrow = document.getElementById('arrow-' + id);
  if (!body) return;
  body.classList.toggle('open');
  if (arrow) arrow.classList.toggle('open');
}

function toggleFinding(headerEl) {
  const body = headerEl.nextElementSibling;
  const arrow = headerEl.querySelector('.arrow');
  if (!body) return;
  body.classList.toggle('open');
  if (arrow) arrow.classList.toggle('open');
}

function expandAllRows(srcId) {
  document.querySelectorAll('.detail-panel').forEach(el => { el.classList.add('open'); const r = el.closest('tr.row'); if (r) r.classList.add('expanded'); });
}

function collapseAllRows(srcId) {
  document.querySelectorAll('.detail-panel').forEach(el => { el.classList.remove('open'); const r = el.closest('tr.row'); if (r) r.classList.remove('expanded'); });
}

function expandAllFindings() {
  document.querySelectorAll('.trace-finding-body').forEach(el => el.classList.add('open'));
  document.querySelectorAll('.trace-finding-header .arrow').forEach(el => el.classList.add('open'));
}

function collapseAllFindings() {
  document.querySelectorAll('.trace-finding-body').forEach(el => el.classList.remove('open'));
  document.querySelectorAll('.trace-finding-header .arrow').forEach(el => el.classList.remove('open'));
}

function copyToClipboard(btn, text) {
  if (typeof text !== 'string') text = JSON.stringify(text, null, 2);
  navigator.clipboard.writeText(text).then(() => {
    btn.textContent = 'Copied!';
    btn.classList.add('copied');
    setTimeout(() => { btn.textContent = 'Copy'; btn.classList.remove('copied'); }, 1500);
  });
}

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  setTimeout(() => t.classList.remove('show'), 2000);
}

function handleHash() {
  const h = location.hash.slice(1);
  if (!h) return;
  const el = document.getElementById('det-' + h);
  if (el) { el.classList.add('open'); el.scrollIntoView({behavior:'smooth',block:'center'}); }
}

function onSort(srcId, key) {
  const cur = sortState[srcId] || {};
  sortState[srcId] = cur.key === key ? { key: key, asc: !cur.asc } : { key: key, asc: true };
  render();
}

function onFilter(srcId, col, val) {
  if (!filterState[srcId]) filterState[srcId] = {};
  filterState[srcId][col] = val;
  render();
}

function onSearch(srcId, val) { searchText[srcId] = val; render(); }

// ── Benchmark: server files + upload + generic JSON -> tables ──

function isScalar(v) { return v === null || ['string','number','boolean'].includes(typeof v); }

async function loadBenchFiles() {
  try {
    const resp = await fetch('/api/benchmark/files');
    const payload = await resp.json();
    BENCH_FILES = payload.files || [];
  } catch(e) { BENCH_FILES = []; }
  if (activeTab === 'benchmark' && !benchData) render();
}

async function loadBenchFile(path) {
  try {
    const resp = await fetch('/api/benchmark/file?path=' + encodeURIComponent(path));
    if (!resp.ok) throw new Error(await resp.text());
    const payload = await resp.json();
    benchData = payload.data;
    benchName = path;
    resetBenchState();
    render();
  } catch(e) { showToast('Failed to load ' + path); }
}

function resetBenchState() { benchSearch = ''; benchClassFilter = '__all__'; benchSort = {}; }

function clearBench() { benchData = null; benchName = ''; resetBenchState(); render(); }

function handleBenchFile(file) {
  if (!file) return;
  if (!/\.(json|jsonl)$/i.test(file.name)) { showToast('Only .json / .jsonl files'); return; }
  const reader = new FileReader();
  reader.onload = () => {
    const text = String(reader.result || '');
    try {
      benchData = JSON.parse(text);
    } catch(e) {
      const rows = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean)
        .map(l => { try { return JSON.parse(l); } catch(_) { return {value: l}; } });
      if (!rows.length) { showToast('Invalid JSON file'); return; }
      benchData = rows;
    }
    benchName = file.name;
    resetBenchState();
    switchTab('benchmark');
    showToast('Loaded ' + file.name);
  };
  reader.readAsText(file);
}

function onBenchUpload(input) {
  if (input.files && input.files[0]) handleBenchFile(input.files[0]);
  input.value = '';
}

function onBenchSearch(v) {
  benchSearch = v;
  render();
  const inp = document.getElementById('bench-search');
  if (inp) { inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length); }
}

function onBenchClass(val) { benchClassFilter = val; render(); }

function onBenchSort(ti, key) {
  const id = ti + ':' + key;
  const cur = benchSort[id];
  benchSort[id] = {asc: cur ? !cur.asc : true};
  render();
}

// Any nested object/array becomes a table: scalars -> field/value rows,
// arrays -> one row per element, maps of arrays -> one row per key.
function benchCollectTables(data) {
  const tables = [];
  function addTable(title, rows) {
    if (Array.isArray(rows) && rows.length) tables.push({title: title || 'Rows', rows: rows});
  }
  function addObjectTable(title, obj) {
    const rows = Object.entries(obj).filter(([,v]) => isScalar(v)).map(([k,v]) => ({field: k, value: v}));
    if (rows.length) tables.push({title: title || 'Summary', rows: rows});
  }
  function walk(obj, prefix, depth) {
    if (Array.isArray(obj)) { addTable(prefix, obj); return; }
    if (!obj || typeof obj !== 'object') return;
    addObjectTable(prefix, obj);
    if (depth >= 3) return;
    for (const [k, v] of Object.entries(obj)) {
      if (isScalar(v)) continue;
      const title = prefix ? prefix + '.' + k : k;
      if (Array.isArray(v)) {
        addTable(title, v);
      } else if (v && typeof v === 'object') {
        const vals = Object.values(v);
        const arrayVals = vals.filter(Array.isArray).length;
        if (vals.length && arrayVals >= Math.ceil(vals.length / 2)) {
          const rows = Object.entries(v).map(([kk, vv]) =>
            Array.isArray(vv) ? {key: kk, count: vv.length, value: vv} : Object.assign({key: kk}, vv));
          addTable(title, rows);
        } else {
          walk(v, title, depth + 1);
        }
      }
    }
  }
  walk(data, '', 0);
  return tables;
}

function benchColumns(rows) {
  const cols = []; const seen = new Set();
  for (const r of rows) {
    if (r && typeof r === 'object' && !Array.isArray(r)) {
      for (const k of Object.keys(r)) if (!seen.has(k)) { seen.add(k); cols.push(k); }
    } else if (!seen.has('value')) { seen.add('value'); cols.push('value'); }
  }
  return cols;
}

function benchRowVal(row, col) {
  if (!row || typeof row !== 'object' || Array.isArray(row)) return col === 'value' ? row : undefined;
  return row[col];
}

function benchMetricCards(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return [];
  const sources = [];
  if (data.summary) sources.push(data.summary);
  if (data.pooled) {
    sources.push(data.pooled);
    for (const v of Object.values(data.pooled)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) sources.push(v);
    }
  }
  sources.push(data);
  const wanted = ['precision','recall','accuracy','coverage_any','coverage_discovery','coverage_workflow','tp','fp','fn','tn','supported','unsupported','mean_confidence','tool_error_rate'];
  const cards = []; const seen = new Set();
  for (const src of sources) {
    for (const k of wanted) {
      if (seen.has(k) || !(k in src) || !isScalar(src[k])) continue;
      cards.push({label: k, value: src[k]}); seen.add(k);
    }
  }
  return cards.slice(0, 8);
}

function benchFmtVal(key, val) {
  if (typeof val === 'number' && val >= 0 && val <= 1 && /^(precision|recall|accuracy|coverage|.*_rate|.*agreement)$/.test(key)) {
    return (val * 100).toFixed(1) + '%';
  }
  return String(val);
}

function benchCell(key, val) {
  if (val === null || val === undefined || val === '') return '<span style="color:var(--fg2)">&mdash;</span>';
  if (Array.isArray(val)) return '<span class="badge badge-gray">' + val.length + ' items</span>';
  if (typeof val === 'object') {
    const s = JSON.stringify(val);
    return '<span title="' + esc(s) + '" style="font-family:var(--mono);font-size:11px;color:var(--fg2)">' + esc(s.length > 60 ? s.slice(0, 60) + '&hellip;' : s) + '</span>';
  }
  if (key === 'classification') {
    const cls = {TP: 'badge-green', FP: 'badge-red', FN: 'badge-yellow', TN: 'badge-blue'}[String(val)] || 'badge-gray';
    return '<span class="badge ' + cls + '">' + esc(String(val)) + '</span>';
  }
  if (key === 'severity' || key === 'finding_severity') {
    const cls = {critical: 'badge-red', high: 'badge-red', medium: 'badge-yellow', low: 'badge-blue'}[String(val).toLowerCase()] || 'badge-gray';
    return '<span class="badge ' + cls + '">' + esc(String(val)) + '</span>';
  }
  if (key === 'verdict') return '<span class="badge ' + badgeClass(String(val)) + '">' + esc(String(val)) + '</span>';
  if (typeof val === 'boolean') return '<span class="badge ' + (val ? 'badge-green' : 'badge-gray') + '">' + val + '</span>';
  if (key === 'field') return '<span style="font-family:var(--mono);font-size:12px;color:var(--accent)">' + esc(String(val)) + '</span>';
  if (key === 'value' && typeof val === 'number' && val >= 0 && val <= 1) return esc(benchFmtVal(key, val));
  const s = String(val);
  return s.length > 80 ? '<span title="' + esc(s) + '">' + esc(s.slice(0, 80)) + '&hellip;</span>' : esc(s);
}

function benchUploadHtml() {
  return '<div class="upload-zone" onclick="document.getElementById(\'bench-upload\').click()">'
    + '<div style="font-size:15px">Drop a .json file anywhere, or click to upload</div>'
    + '<div class="upload-sub">Any benchmark JSON / JSONL &middot; parsed locally in your browser</div></div>'
    + '<input type="file" id="bench-upload" accept=".json,.jsonl,application/json" style="display:none" onchange="onBenchUpload(this)">';
}

function renderBenchmark(el) {
  if (!benchData) {
    let html = '<h2 style="margin-bottom:16px">Benchmark Results</h2>';
    html += benchUploadHtml();
    html += '<h3 class="bench-title">Server files &middot; benchmark/results/ <span class="count">(' + BENCH_FILES.length + ')</span></h3>';
    if (!BENCH_FILES.length) {
      html += '<div class="empty"><div class="icon">&#128269;</div>No JSON files under benchmark/results/ yet &mdash; upload one above</div>';
    } else {
      for (const f of BENCH_FILES) {
        const kb = (f.size / 1024).toFixed(1) + ' KB';
        html += '<div class="bench-file" onclick="loadBenchFile(\'' + esc(f.path) + '\')">'
          + '<span class="badge badge-blue">' + esc(f.folder) + '</span>'
          + '<span class="bf-name">' + esc(f.name) + '</span>'
          + '<span class="bf-meta">' + kb + ' &middot; ' + fmtTs(f.modified) + '</span></div>';
      }
    }
    el.innerHTML = html;
    return;
  }

  const tables = benchCollectTables(benchData);
  const cards = benchMetricCards(benchData);
  const classVals = [];
  for (const t of tables) for (const r of t.rows) {
    if (r && typeof r === 'object' && r.classification && !classVals.includes(r.classification)) classVals.push(r.classification);
  }

  let html = '<h2 style="margin-bottom:8px">Benchmark Results</h2>';
  html += '<div style="display:flex;align-items:center;gap:10px;margin-bottom:16px;flex-wrap:wrap">'
    + '<span class="badge badge-blue" style="font-family:var(--mono)">' + esc(benchName) + '</span>'
    + '<button class="bench-pill" onclick="clearBench()">&#10005; Close file</button>'
    + '<button class="bench-pill" onclick="document.getElementById(\'bench-upload\').click()">Upload another</button></div>';
  html += '<input type="file" id="bench-upload" accept=".json,.jsonl,application/json" style="display:none" onchange="onBenchUpload(this)">';

  if (cards.length) {
    html += '<div class="cards">';
    for (const c of cards) {
      html += '<div class="card"><div class="label">' + esc(c.label.replace(/_/g, ' ')) + '</div><div class="value">' + esc(benchFmtVal(c.label, c.value)) + '</div></div>';
    }
    html += '</div>';
  }

  html += '<div class="controls-bar" style="flex-wrap:wrap">';
  html += '<input class="search-box" id="bench-search" type="text" placeholder="Search all tables..." value="' + esc(benchSearch) + '" oninput="onBenchSearch(this.value)">';
  if (classVals.length > 1) {
    html += '<span style="font-size:12px;color:var(--fg2)">Classification:</span>';
    html += '<button class="bench-pill' + (benchClassFilter === '__all__' ? ' active' : '') + '" onclick="onBenchClass(\'__all__\')">All</button>';
    for (const v of classVals) {
      html += '<button class="bench-pill' + (benchClassFilter === v ? ' active' : '') + '" onclick="onBenchClass(\'' + esc(v) + '\')">' + esc(v) + '</button>';
    }
  }
  html += '<button onclick="expandAllRows(\'benchmark\')">Expand All</button>';
  html += '<button onclick="collapseAllRows(\'benchmark\')">Collapse All</button>';
  html += '</div>';
  html += '<div style="font-size:12px;color:var(--fg2);margin-bottom:8px">Click a row to expand its full JSON.</div>';

  const filtering = !!benchSearch || benchClassFilter !== '__all__';
  tables.forEach((t, ti) => {
    const cols = benchColumns(t.rows);
    let rows = t.rows;
    if (benchClassFilter !== '__all__' && cols.includes('classification')) {
      rows = rows.filter(r => String(r && r.classification) === benchClassFilter);
    }
    if (benchSearch) {
      const q = benchSearch.toLowerCase();
      rows = rows.filter(r => JSON.stringify(r).toLowerCase().includes(q));
    }
    const activeSort = Object.entries(benchSort).find(([id]) => id.startsWith(ti + ':'));
    if (activeSort) {
      const key = activeSort[0].slice(String(ti).length + 1);
      const asc = activeSort[1].asc;
      rows = [...rows].sort((a, b) => {
        let va = benchRowVal(a, key), vb = benchRowVal(b, key);
        if (va == null) va = ''; if (vb == null) vb = '';
        return asc ? String(va).localeCompare(String(vb), undefined, {numeric: true})
                   : String(vb).localeCompare(String(va), undefined, {numeric: true});
      });
    }
    if (!rows.length && filtering) return;
    html += '<h3 class="bench-title">' + esc(t.title) + ' <span class="count">(' + rows.length + ' rows)</span></h3>';
    if (!rows.length) {
      html += '<div class="empty" style="padding:16px">No rows</div>';
      return;
    }
    html += '<div class="table-wrap bench-scroll"><table><tr>';
    for (const c of cols) {
      const isSorted = activeSort && activeSort[0] === ti + ':' + c;
      const arrow = isSorted ? (activeSort[1].asc ? '&#9650;' : '&#9660;') : '&#9660;';
      html += '<th' + (isSorted ? ' class="sorted"' : '') + ' onclick="onBenchSort(' + ti + ',\'' + esc(c) + '\')">' + esc(c) + ' <span class="sort-arrow">' + arrow + '</span></th>';
    }
    html += '</tr>';
    rows.forEach((row, ri) => {
      const rid = 'bench-' + ti + '-' + ri;
      html += '<tr class="row" onclick="toggleDetail(\'' + rid + '\')" style="cursor:pointer">';
      for (const c of cols) {
        let v = benchRowVal(row, c);
        if (c === 'value' && typeof v === 'number' && cols.join() === 'field,value') {
          v = benchFmtVal(benchRowVal(row, 'field') || '', v);
        }
        html += '<td>' + benchCell(c, v) + '</td>';
      }
      html += '</tr>';
      html += '<tr><td colspan="' + cols.length + '" style="padding:0"><div class="detail-panel" id="det-' + rid + '"><pre>' + esc(JSON.stringify(row, null, 2)) + '</pre></div></td></tr>';
    });
    html += '</table></div>';
  });

  if (!tables.length) html += '<div class="empty"><div class="icon">&#128269;</div>JSON contains no tabular data</div>';
  el.innerHTML = html;
}

window.addEventListener('dragover', e => { e.preventDefault(); document.body.classList.add('dragging'); });
window.addEventListener('dragleave', e => { if (!e.relatedTarget) document.body.classList.remove('dragging'); });
window.addEventListener('drop', e => {
  e.preventDefault();
  document.body.classList.remove('dragging');
  const f = e.dataTransfer.files && e.dataTransfer.files[0];
  if (f) handleBenchFile(f);
});

window.addEventListener('hashchange', handleHash);
loadAll();
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, content_type, body):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/":
            self._send(200, "text/html; charset=utf-8", DASHBOARD_HTML)
            return

        if path == "/api/telemetry":
            payload = {
                "config": {
                    sid: {
                        "label": src["label"],
                        "columns": src["columns"],
                        "expand_fields": src.get("expand_fields", []),
                        "filters": src.get("filters", []),
                        "sort_default": src.get("sort_default", ""),
                    }
                    for sid, src in TELEMETRY_SOURCES.items()
                },
                "data": {sid: _dedup(load_source(sid)) for sid in TELEMETRY_SOURCES},
                "_stats": build_overview(),
            }
            self._send(200, "application/json; charset=utf-8", json.dumps(payload, default=str))
            return

        if path == "/api/benchmark/files":
            payload = {"dir": str(BENCHMARK_DIR), "files": list_benchmark_files()}
            self._send(200, "application/json; charset=utf-8", json.dumps(payload, default=str))
            return

        if path == "/api/benchmark/file":
            rel = parse_qs(urlparse(self.path).query).get("path", [""])[0]
            try:
                data = load_benchmark_file(rel)
            except ValueError:
                self._send(400, "application/json; charset=utf-8", json.dumps({"error": "invalid path"}))
                return
            except FileNotFoundError:
                self._send(404, "application/json; charset=utf-8", json.dumps({"error": "not found"}))
                return
            except json.JSONDecodeError as exc:
                self._send(400, "application/json; charset=utf-8", json.dumps({"error": f"invalid JSON: {exc}"}))
                return
            payload = {"path": rel, "data": data}
            self._send(200, "application/json; charset=utf-8", json.dumps(payload, default=str))
            return

        self._send(404, "text/plain", "Not found")


def main():
    parser = argparse.ArgumentParser(description="Telemetry Dashboard")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()

    server = HTTPServer((args.host, args.port), Handler)
    url = f"http://{args.host}:{args.port}"
    print(f"\n  Dashboard running at {url}\n")
    print(f"  Data directory : {DATA_DIR}")
    print(f"  Sources        : {', '.join(TELEMETRY_SOURCES.keys())}")
    print(f"  Benchmark files: {len(list_benchmark_files())} under {BENCHMARK_DIR}")
    print(f"\n  Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.")
        server.server_close()


if __name__ == "__main__":
    main()
