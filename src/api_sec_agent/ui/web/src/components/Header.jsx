import { Terminal } from "lucide-react";
import StatusDot from "./StatusDot";

export default function Header({ state }) {
  const runState = state.error ? "error" : state.running ? "active" : state.started ? "done" : "pending";
  const label = state.error
    ? "error"
    : state.running
      ? "scanning"
      : state.started
        ? "complete"
        : "idle";

  return (
    <header className="border-b border-line px-6 py-3 flex items-center justify-between shrink-0">
      <div className="flex items-center gap-2.5">
        <div className="w-6 h-6 rounded-sm bg-accent flex items-center justify-center">
          <Terminal size={14} className="text-ink" />
        </div>
        <span className="font-mono text-[13px] tracking-tight text-fg">
          probe<span className="text-muted">.agent</span>
        </span>
        {state.targetUrl && (
          <span className="font-mono text-[11px] text-dim ml-3 hidden sm:inline">{state.targetUrl}</span>
        )}
      </div>
      <div className="flex items-center gap-4 font-mono text-[11px] text-muted">
        {state.stats.duration && <span>{state.stats.duration}</span>}
        {state.ws !== "open" && <span className="text-bad">disconnected — retrying</span>}
        <span className="flex items-center gap-2">
          <StatusDot state={runState} />
          {label}
        </span>
      </div>
    </header>
  );
}
