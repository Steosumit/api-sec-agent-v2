import { Check } from "lucide-react";
import { STAGES } from "../config";

const SUB_BY_STATE = { hitl: "awaiting approval", active: "in progress", done: "complete" };

export default function PipelineStepper({ state }) {
  return (
    <div className="flex-1 p-5 overflow-y-auto">
      <div className="text-[10px] uppercase tracking-wider text-muted font-mono mb-4">Pipeline</div>
      <div className="relative">
        {STAGES.map((s, i) => {
          const st = state.stages[s.id] || "pending";
          const Icon = s.icon;
          const isLast = i === STAGES.length - 1;
          return (
            <div key={s.id} className="relative flex gap-3 pb-6 last:pb-0">
              {!isLast && (
                <div className={`absolute left-[13px] top-6 w-px h-full ${st === "done" ? "bg-ok" : "bg-line"}`} />
              )}
              <div
                className={`relative z-10 w-[27px] h-[27px] rounded-full flex items-center justify-center border shrink-0
                  ${st === "done" ? "bg-ok/10 border-ok" : ""}
                  ${st === "active" ? "bg-accent/10 border-accent" : ""}
                  ${st === "hitl" ? "bg-hitl/10 border-hitl" : ""}
                  ${st === "pending" ? "bg-surface border-line" : ""}`}
              >
                {st === "done" ? (
                  <Check size={13} className="text-ok" />
                ) : (
                  <Icon size={13} className={st === "active" ? "text-accent" : st === "hitl" ? "text-hitl" : "text-faint"} />
                )}
              </div>
              <div className="pt-0.5 min-w-0">
                <div className={`text-[12.5px] font-medium ${st === "pending" ? "text-dead" : "text-fg"}`}>{s.label}</div>
                <div className="text-[11px] text-dim font-mono mt-0.5">
                  {SUB_BY_STATE[st] || s.sub}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
