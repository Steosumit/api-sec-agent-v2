const timeOf = (iso) => {
  try {
    return new Date(iso).toLocaleTimeString("en-US", { hour12: false });
  } catch {
    return "";
  }
};

const clip = (v, n = 140) => {
  const s = typeof v === "string" ? v : JSON.stringify(v);
  if (!s) return "";
  return s.length > n ? s.slice(0, n) + "…" : s;
};

const statusColor = (code) =>
  code == null ? "text-dim" : code < 400 ? "text-ok" : code < 500 ? "text-accent" : "text-bad";

const PHASE_STYLE = {
  contextualize: "text-dim border-line",
  command: "text-muted border-line",
  tool_call: "text-accent border-accent/40",
  observe: "text-ok border-ok/40",
  verdict: "text-hitl border-hitl/40",
};

function httpRow(step, i) {
  return (
    <div key={`http-${i}`} className="flex items-center gap-2 text-mute">
      <span className="text-faint shrink-0">{step.t}</span>
      <span className="px-1 rounded border text-[10px] shrink-0 text-hitl border-hitl/40">http</span>
      <span className="shrink-0">{step.method}</span>
      <span className="text-fg truncate">{step.url}</span>
      {step.running ? (
        <span className="text-accent shrink-0">…</span>
      ) : (
        <span className={`shrink-0 ${statusColor(step.statusCode)}`}>→ {step.statusCode}</span>
      )}
      {step.auth && <span className="text-accent text-[10px] shrink-0">auth retry</span>}
      {step.findings > 0 && <span className="text-bad text-[10px] shrink-0">{step.findings} finding(s)</span>}
    </div>
  );
}

function loopRow(rec, i) {
  const style = PHASE_STYLE[rec.phase] || PHASE_STYLE.command;
  let body = null;
  if (rec.phase === "tool_call") {
    body = (
      <>
        <span className="text-accent shrink-0">{rec.tool || "?"}</span>
        <span className="text-dim truncate">{clip(rec.args?.raw ?? rec.args)}</span>
      </>
    );
  } else if (rec.phase === "observe") {
    body = (
      <>
        {rec.status != null && <span className={`shrink-0 ${statusColor(rec.status)}`}>status {rec.status}</span>}
        {rec.ms != null && <span className="text-dim shrink-0">{rec.ms}ms</span>}
        <span className={`truncate ${rec.error ? "text-bad" : "text-dim"}`}>{clip(rec.observation, 160)}</span>
      </>
    );
  } else if (rec.phase === "verdict") {
    body = <span className="text-hitl truncate">{clip(rec.observation, 160)}</span>;
  } else if (rec.phase === "command") {
    body = <span className="text-dim truncate">model turn {rec.turn ?? "?"}</span>;
  } else {
    body = <span className="text-dim truncate">finding {rec.finding_id}</span>;
  }

  return (
    <div key={`loop-${i}`} className="flex items-center gap-2 text-mute">
      <span className="text-faint shrink-0">{timeOf(rec.timestamp)}</span>
      <span className={`px-1 rounded border text-[10px] shrink-0 ${style}`}>{rec.phase}</span>
      {body}
    </div>
  );
}

export default function ToolCalls({ state }) {
  const httpEntries = Object.values(state.stepStates || {}).filter((s) => s.method);
  const rows = [
    ...httpEntries.map((s) => ({ ts: s.ts || "", render: httpRow, payload: s })),
    ...state.loopRecords.map((r) => ({ ts: r.timestamp || "", render: loopRow, payload: r })),
  ].sort((a, b) => (a.ts < b.ts ? 1 : -1));

  if (rows.length === 0) {
    return (
      <div className="text-faint italic font-mono text-[12px]">
        {state.started ? "no calls yet…" : "waiting for scan to start…"}
      </div>
    );
  }
  if (!state.telemetryOnline) {
    return <div className="text-bad font-mono text-[12px]">telemetry API unavailable</div>;
  }
  return (
    <div className="space-y-1.5 font-mono text-[12px]">
      {rows.slice(0, 250).map((r, i) => r.render(r.payload, i))}
    </div>
  );
}
