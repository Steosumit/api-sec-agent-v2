import { useSyncExternalStore } from "react";
import { STAGE_IDS, NODE_TO_STAGE } from "./config";

// ── state ────────────────────────────────────────────────────────────────

const freshStages = () => Object.fromEntries(STAGE_IDS.map((id) => [id, "pending"]));

const initialState = () => ({
  ws: "connecting", // connecting | open | closed
  started: false, // a scan has been launched (inputs lock)
  running: false, // pipeline currently executing
  error: null,
  targetUrl: "",
  stages: freshStages(),
  activeStage: null,
  stats: { endpoints: 0, findings: 0, verified: 0, duration: null },
  endpointSources: { ffuf: 0, nuclei: 0, browser: 0, skipped: 0 },
  discoveryFeed: [], // newest first: {t, source, url, method, purpose}
  sequences: null, // sequences_deduced payload {count, sequences[]}
  steps: [], // selected workflow steps [{method,url,purpose}]
  stepStates: {}, // index → {running, statusCode, findings, auth}
  prompt: null, // {id, text, kind, options}
  findings: [], // newest first
  skillMatches: {}, // findingId → {skills: [{id, name, trigger}], url, method}
  verifications: [], // newest first: {id, type, url, state, confidence, rationale}
  reportHtml: null,
  reportConfirmed: null,
  llmRecords: [], // newest first (telemetry API)
  loopRecords: [], // newest first (telemetry API)
  skillRecords: [], // newest first (telemetry API)
  telemetryOnline: true,
});

let state = initialState();
const listeners = new Set();

function set(partial) {
  state = { ...state, ...partial };
  listeners.forEach((l) => l());
}

const subscribe = (fn) => {
  listeners.add(fn);
  return () => listeners.delete(fn);
};

export const usePipeline = () => useSyncExternalStore(subscribe, () => state);

// ── stage machine ────────────────────────────────────────────────────────

function activateStage(stageId) {
  if (!stageId) return;
  const stages = { ...state.stages };
  const idx = STAGE_IDS.indexOf(stageId);
  STAGE_IDS.forEach((id, i) => {
    if (i < idx && stages[id] !== "done") stages[id] = "done";
  });
  if (stages[stageId] !== "done") stages[stageId] = "active";
  set({ stages, activeStage: stageId });
}

function completeStages(...ids) {
  const stages = { ...state.stages };
  let changed = false;
  ids.forEach((id) => {
    if (id && stages[id] !== "done") {
      stages[id] = "done";
      changed = true;
    }
  });
  if (changed) set({ stages });
}

function setStageState(id, value) {
  if (state.stages[id] === value) return;
  set({ stages: { ...state.stages, [id]: value } });
}

// ── event application ────────────────────────────────────────────────────

const timeOf = (iso) => {
  try {
    return new Date(iso).toLocaleTimeString("en-US", { hour12: false });
  } catch {
    return "";
  }
};

function applyEvent({ type, data = {}, timestamp }) {
  const t = timeOf(timestamp || new Date().toISOString());
  switch (type) {
    case "pipeline_started": {
      const ws = state.ws;
      state = { ...initialState(), ws, started: true, running: true, targetUrl: data.target_url || "" };
      listeners.forEach((l) => l());
      activateStage("discovery");
      break;
    }

    case "pipeline_complete": {
      const stages = { ...state.stages };
      if (!data.error) STAGE_IDS.forEach((id) => (stages[id] = "done"));
      set({
        stages,
        running: false,
        error: data.error || null,
        stats: {
          endpoints: data.endpoints ?? state.stats.endpoints,
          findings: data.findings ?? state.stats.findings,
          verified: data.verified ?? state.stats.verified,
          duration: data.duration || null,
        },
      });
      break;
    }

    case "node_started":
      activateStage(NODE_TO_STAGE[data.node]);
      break;

    case "node_complete":
      if (data.node === "secondary_testing") completeStages("sanity", "verify");
      else if (NODE_TO_STAGE[data.node]) completeStages(NODE_TO_STAGE[data.node]);
      break;

    case "ffuf_result":
    case "nuclei_result":
    case "browser_result": {
      const source = type.split("_")[0];
      const rows = (data.endpoints || []).map((ep) => ({
        t, source, url: ep.url, method: ep.method, purpose: ep.purpose || "",
      }));
      set({ discoveryFeed: [...rows.reverse(), ...state.discoveryFeed].slice(0, 400) });
      break;
    }

    case "endpoints_discovered":
      set({
        stats: { ...state.stats, endpoints: data.total ?? 0 },
        endpointSources: {
          ffuf: data.ffuf ?? 0,
          nuclei: data.nuclei ?? 0,
          browser: data.browser ?? 0,
          skipped: data.skipped ?? 0,
        },
      });
      break;

    case "sequences_deduced":
      set({ sequences: data });
      break;

    case "sequence_selected":
      set({ steps: data.steps || [], stepStates: {} });
      break;

    case "step_executing":
      set({
        stepStates: {
          ...state.stepStates,
          [data.index]: { t, ts: timestamp || "", method: data.method, url: data.url, running: true },
        },
      });
      break;

    case "step_complete": {
      const prev = state.stepStates[data.index] || {};
      set({
        stepStates: {
          ...state.stepStates,
          [data.index]: { ...prev, t, ts: timestamp || prev.ts || "", method: data.method, url: data.url, running: false, statusCode: data.status_code, findings: data.findings },
        },
      });
      break;
    }

    case "auth_attempt": {
      const idx = (data.step ?? 0) - 1;
      const prev = state.stepStates[idx] || {};
      set({ stepStates: { ...state.stepStates, [idx]: { ...prev, auth: true } } });
      break;
    }

    case "finding": {
      // the node emits live AND server.py replays all findings afterwards — dedupe by id
      if (data.id && state.findings.some((f) => f.id === data.id)) break;
      const findings = [{ t, status: "candidate", ...data }, ...state.findings];
      set({ findings, stats: { ...state.stats, findings: findings.length } });
      break;
    }

    case "skill_matched": {
      const skills = data.skills || [];
      if (skills.length > 0 && data.id) {
        set({
          skillMatches: {
            ...state.skillMatches,
            [data.id]: { skills, url: data.url || "", method: data.method || "" },
          },
        });
      }
      break;
    }

    case "verification_started":
      set({
        verifications: [
          { t, id: data.id, type: data.type, url: data.url, state: "active" },
          ...state.verifications,
        ],
      });
      break;

    case "finding_verified":
    case "finding_refuted": {
      const verdict = type === "finding_verified" ? "verified" : "refuted";
      const verifications = state.verifications.map((v) =>
        v.id === data.id
          ? { ...v, state: verdict, confidence: data.confidence, rationale: data.rationale }
          : v,
      );
      const findings = state.findings.map((f) =>
        f.id && f.id === data.id ? { ...f, status: verdict === "verified" ? "verified" : "refuted" } : f,
      );
      set({ verifications, findings });
      // first verdict flips the stage from sanity to verify
      if (state.stages.sanity === "active") {
        completeStages("sanity");
        activateStage("verify");
      }
      if (verdict === "verified") {
        set({ stats: { ...state.stats, verified: state.stats.verified + 1 } });
      }
      break;
    }

    case "report_ready":
      set({ reportHtml: data.html || null, reportConfirmed: data.confirmed ?? 0 });
      break;

    case "prompt_request":
      set({ prompt: { id: data.id, text: data.text || "", kind: data.kind || "text", options: data.options || [] } });
      if (state.activeStage === "workflow") setStageState("workflow", "hitl");
      break;

    case "error":
      set({ error: data.message || "unknown error" });
      break;

    default:
      break; // log, ffuf_started, etc. — covered by richer events
  }
}

// ── websocket ────────────────────────────────────────────────────────────

let socket = null;

function connect() {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  socket = new WebSocket(`${proto}//${location.host}/ws/pipeline`);
  socket.onopen = () => set({ ws: "open" });
  socket.onmessage = (e) => {
    try {
      applyEvent(JSON.parse(e.data));
    } catch (err) {
      console.error("bad pipeline event", err);
    }
  };
  socket.onclose = () => {
    set({ ws: "closed" });
    setTimeout(connect, 3000);
  };
  socket.onerror = () => socket.close();
}

function send(payload) {
  if (socket && socket.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify(payload));
  }
}

// ── actions ──────────────────────────────────────────────────────────────

export function startScan(targetUrl, username, password) {
  const credentials = {};
  if (username) credentials.email = username;
  if (password) credentials.password = password;
  set({ started: true, running: true });
  send({ action: "start", target_url: targetUrl, credentials });
}

export function answerPrompt(answer) {
  if (!state.prompt) return;
  send({ action: "prompt_response", id: state.prompt.id, answer });
  set({ prompt: null });
  if (state.stages.workflow === "hitl") setStageState("workflow", "active");
}

// ── telemetry polling (JSONL via REST) ───────────────────────────────────

async function fetchTelemetry() {
  try {
    const [llm, loop, skills] = await Promise.all([
      fetch("/api/telemetry/llm?tail=150").then((r) => r.json()),
      fetch("/api/telemetry/verify_loop?tail=250").then((r) => r.json()),
      fetch("/api/telemetry/skill_matches?tail=100").then((r) => r.json()),
    ]);
    set({
      llmRecords: (llm.records || []).slice().reverse(),
      loopRecords: (loop.records || []).slice().reverse(),
      skillRecords: (skills.records || []).slice().reverse(),
      telemetryOnline: true,
    });
  } catch {
    set({ telemetryOnline: false });
  }
}

// ── module init ──────────────────────────────────────────────────────────

connect();
fetchTelemetry();
setInterval(fetchTelemetry, 3000);
