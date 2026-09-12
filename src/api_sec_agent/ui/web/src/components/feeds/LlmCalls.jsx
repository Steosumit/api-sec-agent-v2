import { useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";

const timeOf = (iso) => {
  try {
    return new Date(iso).toLocaleTimeString("en-US", { hour12: false });
  } catch {
    return "";
  }
};

const FIELDS = ["system_prompt", "human_prompt", "raw_response", "canonical_output", "tool_calls", "error"];

function Row({ rec, i }) {
  const [open, setOpen] = useState(false);
  const ok = rec.parsed_ok !== false;
  const toolCount = Array.isArray(rec.tool_calls) ? rec.tool_calls.length : 0;

  return (
    <div className="border border-line rounded-md bg-surface/40">
      <button
        onClick={() => setOpen((o) => !o)}
        className="w-full flex items-center gap-2 px-2.5 py-1.5 text-left hover:bg-surface/60 rounded-md"
      >
        {open ? <ChevronDown size={12} className="text-dim shrink-0" /> : <ChevronRight size={12} className="text-dim shrink-0" />}
        <span className="text-faint shrink-0">{timeOf(rec.timestamp)}</span>
        <span className="px-1 rounded border border-accent/40 text-accent text-[10px] shrink-0">{rec.source || "?"}</span>
        {rec.turn != null && <span className="text-dim shrink-0">turn {rec.turn}</span>}
        {toolCount > 0 && <span className="text-hitl shrink-0">{toolCount} tool call{toolCount > 1 ? "s" : ""}</span>}
        <span className={`ml-auto shrink-0 ${ok ? "text-ok" : "text-bad"}`}>{ok ? "parsed" : "parse error"}</span>
      </button>
      {open && (
        <div className="px-3 pb-3 pt-1 space-y-2 border-t border-line">
          {FIELDS.map((f) => {
            const v = rec[f];
            if (v == null || v === "" || (Array.isArray(v) && v.length === 0)) return null;
            return (
              <div key={f}>
                <div className="text-[10px] uppercase tracking-wider text-dim mb-0.5">{f.replace(/_/g, " ")}</div>
                <pre className="whitespace-pre-wrap break-words text-mute bg-panel border border-line rounded p-2 max-h-56 overflow-y-auto">
                  {typeof v === "string" ? v : JSON.stringify(v, null, 2)}
                </pre>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default function LlmCalls({ state }) {
  if (!state.telemetryOnline) {
    return <div className="text-bad font-mono text-[12px]">telemetry API unavailable</div>;
  }
  if (state.llmRecords.length === 0) {
    return <div className="text-faint italic font-mono text-[12px]">no calls yet…</div>;
  }
  return (
    <div className="space-y-1.5 font-mono text-[12px]">
      {state.llmRecords.map((rec, i) => (
        <Row rec={rec} key={i} i={i} />
      ))}
    </div>
  );
}
