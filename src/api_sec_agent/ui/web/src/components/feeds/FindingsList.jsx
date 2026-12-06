const SEV_STYLE = {
  critical: "border-l-bad",
  high: "border-l-accent",
  medium: "border-l-hitl",
  low: "border-l-dim",
  info: "border-l-faint",
};

const SEV_TEXT = {
  critical: "text-bad",
  high: "text-accent",
  medium: "text-hitl",
  low: "text-dim",
  info: "text-faint",
};

const STATUS_STYLE = {
  candidate: "text-hitl border-hitl/40",
  verified: "text-ok border-ok/40",
  refuted: "text-dim border-line",
  false_positive: "text-dim border-line",
  needs_review: "text-accent border-accent/40",
};

export default function FindingsList({ state }) {
  if (state.findings.length === 0) {
    return (
      <div className="text-faint italic font-mono text-[12px]">
        {state.started ? "no findings yet…" : "waiting for scan to start…"}
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {state.findings.map((f, i) => {
        const sev = (f.severity || "info").toLowerCase();
        const status = f.status || "candidate";
        const skills = state.skillMatches[f.id]?.skills || [];
        return (
          <div key={f.id || i} className={`border border-line border-l-4 ${SEV_STYLE[sev] || "border-l-faint"} rounded-md bg-surface/40 p-3`}>
            <div className="flex items-center gap-2 flex-wrap">
              <span className={`text-[11px] font-semibold uppercase tracking-wide ${SEV_TEXT[sev] || "text-faint"}`}>{sev}</span>
              <span className="text-[12.5px] font-medium text-fg">{f.type}</span>
              <span className={`ml-auto px-1.5 rounded border text-[10px] font-mono ${STATUS_STYLE[status] || STATUS_STYLE.candidate}`}>
                {status.replace(/_/g, " ")}
              </span>
            </div>
            {f.description && <div className="text-[12px] text-mute mt-1.5 leading-relaxed">{f.description}</div>}
            {skills.length > 0 && (
              <div className="flex items-center gap-1.5 mt-2 flex-wrap">
                <span className="text-[10px] text-dim font-mono">skills:</span>
                {skills.map((sk) => (
                  <span key={sk.id} className="px-1.5 py-0.5 rounded border border-ok/40 text-ok text-[10px] font-mono" title={`trigger: ${sk.trigger}`}>
                    {sk.name || sk.id}
                  </span>
                ))}
              </div>
            )}
            <div className="flex items-center gap-3 mt-1.5 font-mono text-[11px] text-dim flex-wrap">
              {(f.method || f.url) && (
                <span className="truncate">
                  <span className="text-hitl">{f.method}</span> {f.url}
                </span>
              )}
              {f.owasp_category && <span className="truncate">{f.owasp_category}</span>}
              <span className="text-faint ml-auto">{f.t}</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}
