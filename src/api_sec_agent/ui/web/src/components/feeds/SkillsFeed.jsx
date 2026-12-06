const timeOf = (iso) => {
  try {
    return new Date(iso).toLocaleTimeString("en-US", { hour12: false });
  } catch {
    return "";
  }
};

const TRIGGER_LABEL = {
  finding_types: "type",
  url_patterns: "url",
  owasp_categories: "owasp",
  keywords: "kw",
};

function Row({ rec }) {
  const skills = rec.skills || [];
  return (
    <div className="border border-line rounded-md bg-surface/40 px-2.5 py-2">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-faint shrink-0">{timeOf(rec.timestamp)}</span>
        <span className="px-1 rounded border border-accent/40 text-accent text-[10px] shrink-0">
          {rec.finding_type || "finding"}
        </span>
        <span className="text-dim truncate font-mono text-[10.5px]">{rec.finding_id}</span>
        <span className="ml-auto text-dim shrink-0">
          {skills.length} skill{skills.length === 1 ? "" : "s"}
        </span>
      </div>
      {(rec.finding_method || rec.finding_url) && (
        <div className="mt-1 truncate text-[10.5px]">
          {rec.finding_method && <span className="text-hitl shrink-0">{rec.finding_method}</span>}{" "}
          <span className="text-dim">{rec.finding_url}</span>
        </div>
      )}
      {skills.length > 0 && (
        <div className="flex items-center gap-1.5 mt-1.5 flex-wrap">
          {skills.map((sk) => (
            <span
              key={sk.id}
              className="px-1.5 py-0.5 rounded border border-ok/40 text-ok text-[10px] font-mono"
              title={`${sk.id} · matched on ${sk.trigger}`}
            >
              {sk.name || sk.id}
              {sk.trigger && (
                <span className="text-dim ml-1">[{TRIGGER_LABEL[sk.trigger] || sk.trigger}]</span>
              )}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export default function SkillsFeed({ state }) {
  if (!state.telemetryOnline) {
    return <div className="text-bad font-mono text-[12px]">telemetry API unavailable</div>;
  }
  if (state.skillRecords.length === 0) {
    return (
      <div className="text-faint italic font-mono text-[12px]">
        {state.started ? "no skill matches yet…" : "waiting for scan to start…"}
      </div>
    );
  }
  return (
    <div className="space-y-1.5 font-mono text-[12px]">
      {state.skillRecords.map((rec, i) => (
        <Row rec={rec} key={`${rec.finding_id}-${i}`} />
      ))}
    </div>
  );
}
