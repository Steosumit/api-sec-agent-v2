import { usePipeline } from "./store";
import Header from "./components/Header";
import TargetRail from "./components/TargetRail";
import PipelineStepper from "./components/PipelineStepper";
import StageBanner from "./components/StageBanner";
import HitlPanel from "./components/HitlPanel";
import Console from "./components/Console";

export default function App() {
  const state = usePipeline();

  return (
    <div className="h-screen bg-ink text-fg font-sans flex flex-col overflow-hidden">
      <Header state={state} />
      <div className="flex flex-1 min-h-0">
        <aside className="w-[280px] border-r border-line flex flex-col shrink-0">
          <TargetRail state={state} />
          <PipelineStepper state={state} />
        </aside>
        <main className="flex-1 flex flex-col min-w-0">
          <StageBanner state={state} />
          <HitlPanel state={state} />
          <Console state={state} />
        </main>
      </div>
    </div>
  );
}
