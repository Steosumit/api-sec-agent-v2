import { useEffect, useState } from "react";
import { TABS } from "../config";
import DiscoveryFeed from "./feeds/DiscoveryFeed";
import LlmCalls from "./feeds/LlmCalls";
import ToolCalls from "./feeds/ToolCalls";
import SkillsFeed from "./feeds/SkillsFeed";
import AgentGraph from "./feeds/AgentGraph";
import FindingsList from "./feeds/FindingsList";
import ReportView from "./feeds/ReportView";

const PANELS = {
  discovery: DiscoveryFeed,
  llm: LlmCalls,
  tool: ToolCalls,
  skills: SkillsFeed,
  graph: AgentGraph,
  findings: FindingsList,
  report: ReportView,
};

export default function Console({ state }) {
  const [tab, setTab] = useState("discovery");

  // surface the report as soon as it lands
  useEffect(() => {
    if (state.reportHtml) setTab("report");
  }, [state.reportHtml]);

  const Panel = PANELS[tab] || DiscoveryFeed;
  const fullBleed = tab === "report"; // iframe manages its own layout

  return (
    <>
      <div className="px-6 pt-5 flex gap-1 shrink-0">
        {TABS.map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id)}
            className={`flex items-center gap-1.5 text-[12px] font-mono px-3 py-1.5 rounded-t-md border-b-2 transition
              ${tab === t.id ? "border-accent text-fg" : "border-transparent text-dim hover:text-muted"}`}
          >
            <t.icon size={12} /> {t.label}
            {t.id === "findings" && state.stats.findings > 0 && (
              <span className="ml-1 text-[10px] text-bad">{state.stats.findings}</span>
            )}
          </button>
        ))}
      </div>

      <div className="flex-1 mx-6 mb-6 mt-2 bg-panel border border-line rounded-lg overflow-hidden flex flex-col min-h-0">
        <div className={`flex-1 min-h-0 ${fullBleed ? "" : "overflow-y-auto p-4"}`}>
          <Panel state={state} />
        </div>
      </div>
    </>
  );
}
