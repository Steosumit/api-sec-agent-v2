import { Circle } from "lucide-react";

const SOURCE_STYLE = {
  ffuf: "text-accent border-accent/40",
  nuclei: "text-hitl border-hitl/40",
  browser: "text-ok border-ok/40",
};

export default function DiscoveryFeed({ state }) {
  const { discoveryFeed, endpointSources, started } = state;

  if (!started) {
    return <div className="text-faint italic font-mono text-[12px]">waiting for scan to start…</div>;
  }
  if (discoveryFeed.length === 0) {
    return <div className="text-faint italic font-mono text-[12px]">probing base path…</div>;
  }

  return (
    <div className="space-y-1.5 font-mono text-[12px]">
      <div className="flex gap-3 text-[11px] text-dim pb-2 mb-1 border-b border-line">
        <span>ffuf {endpointSources.ffuf}</span>
        <span>nuclei {endpointSources.nuclei}</span>
        <span>browser {endpointSources.browser}</span>
        {endpointSources.skipped > 0 && <span className="text-bad">skipped {endpointSources.skipped}</span>}
      </div>
      {discoveryFeed.map((e, i) => (
        <div key={i} className="flex items-center gap-2 text-mute">
          <Circle size={5} className="fill-ok text-ok shrink-0" />
          <span className="text-faint shrink-0">{e.t}</span>
          <span className={`px-1 rounded border text-[10px] shrink-0 ${SOURCE_STYLE[e.source] || "text-muted border-line"}`}>
            {e.source}
          </span>
          <span className="text-hitl shrink-0">{e.method}</span>
          <span className="text-fg truncate">{e.url}</span>
          {e.purpose && <span className="text-dim truncate hidden lg:inline">— {e.purpose}</span>}
        </div>
      ))}
    </div>
  );
}
