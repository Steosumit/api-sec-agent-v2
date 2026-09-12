import { ChevronRight } from "lucide-react";
import { STAGES, STAGE_IDS } from "../config";
import StatusDot from "./StatusDot";

export default function StageBanner({ state }) {
  const idx = state.activeStage ? STAGE_IDS.indexOf(state.activeStage) : -1;
  const current = idx >= 0 ? STAGES[idx] : null;
  const dotState = state.error
    ? "error"
    : current && state.stages[current.id] === "hitl"
      ? "hitl"
      : state.running
        ? "active"
        : state.started
          ? "done"
          : "pending";

  return (
    <div className="px-6 py-4 border-b border-line flex items-center justify-between shrink-0">
      <div className="flex items-center gap-2.5 min-w-0">
        <StatusDot state={dotState} />
        <span className="text-[14px] font-semibold truncate">
          {current ? current.label : state.started ? "Pipeline complete" : "Waiting to start"}
        </span>
        {current && (
          <>
            <ChevronRight size={13} className="text-faint shrink-0" />
            <span className="text-[12px] text-muted font-mono shrink-0">
              stage {idx + 1} of {STAGES.length}
            </span>
          </>
        )}
      </div>
      <div className="text-[11px] text-muted font-mono flex items-center gap-4 shrink-0">
        {state.stats.endpoints > 0 && <span>{state.stats.endpoints} endpoints found</span>}
        {state.stats.findings > 0 && (
          <span>
            <span className="text-bad">{state.stats.findings} findings</span>
            {state.stats.verified > 0 && <span className="text-ok"> · {state.stats.verified} verified</span>}
          </span>
        )}
      </div>
    </div>
  );
}
