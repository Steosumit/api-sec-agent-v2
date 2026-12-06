import { Bot } from "lucide-react";
import { AGENT_TREE, MAX_VERIFY_SLOTS } from "../../config";
import { stateColors } from "../StatusDot";

const colW = 210, rowH = 56, boxW = 168, boxH = 44;
const HEIGHT = 6 * rowH + 60;

// verifier chips replace the mockup's fake workers — one chip per finding
// pushed through the verifier, colored by verdict state.
const CHIP_STATES = { active: "active", verified: "done", refuted: "error" };

export default function AgentGraph({ state }) {
  const nodeState = (n) => {
    if (n.stage === null) {
      // orchestrator mirrors the run itself
      return state.error ? "error" : state.running ? "active" : state.started ? "done" : "pending";
    }
    return state.stages[n.stage] || "pending";
  };

  const pos = (n) => ({ x: n.col * colW + 12, y: n.row * rowH + 12 });
  const verifier = AGENT_TREE.find((n) => n.id === "verifier-agent");

  const chips = state.verifications.slice(0, MAX_VERIFY_SLOTS);
  const slots = Array.from({ length: MAX_VERIFY_SLOTS }, (_, i) => chips[i] || null);
  const chipPos = (i) => ({
    x: verifier.col * colW + colW + 12,
    y: (3.2 + i * 0.85) * rowH + 12,
  });

  return (
    <div className="h-full overflow-auto p-4">
      <div className="relative" style={{ width: 3 * colW, height: HEIGHT }}>
        <svg className="absolute inset-0 pointer-events-none" width={3 * colW} height={HEIGHT}>
          {AGENT_TREE.filter((n) => n.parent).map((n) => {
            const p = AGENT_TREE.find((x) => x.id === n.parent);
            const a = pos(p), b = pos(n);
            const x1 = a.x + boxW, y1 = a.y + boxH / 2;
            const x2 = b.x, y2 = b.y + boxH / 2;
            const mx = (x1 + x2) / 2;
            const st = nodeState(n);
            const col = st === "pending" ? "#232838" : stateColors(st).ring;
            return (
              <path
                key={n.id}
                d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`}
                stroke={col} strokeWidth="1.5" fill="none" opacity={st === "pending" ? 0.5 : 1}
              />
            );
          })}
          {slots.map((chip, i) => {
            const a = pos(verifier);
            const b = chipPos(i);
            const x1 = a.x + boxW, y1 = a.y + boxH / 2;
            const x2 = b.x, y2 = b.y + 16;
            const mx = (x1 + x2) / 2;
            const st = chip ? CHIP_STATES[chip.state] || "pending" : "pending";
            const col = st === "pending" ? "#232838" : stateColors(st).ring;
            return (
              <path
                key={`chip-edge-${i}`}
                d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`}
                stroke={col} strokeWidth="1.5" fill="none" opacity={chip ? 1 : 0.25}
              />
            );
          })}
        </svg>

        {AGENT_TREE.map((n) => {
          const st = nodeState(n);
          const c = stateColors(st);
          const p = pos(n);
          return (
            <div
              key={n.id}
              className="absolute rounded-md border flex flex-col justify-center px-3"
              style={{ left: p.x, top: p.y, width: boxW, height: boxH, borderColor: c.ring, background: c.fill }}
            >
              <div className="flex items-center gap-1.5">
                <Bot size={12} style={{ color: c.text }} />
                <span className="text-[11.5px] font-medium" style={{ color: st === "pending" ? "#5C6376" : "#E6E9EF" }}>
                  {n.label}
                </span>
              </div>
              <span className="text-[10px] font-mono mt-0.5" style={{ color: "#6B7284" }}>{n.role}</span>
            </div>
          );
        })}

        {slots.map((chip, i) => {
          const p = chipPos(i);
          const st = chip ? CHIP_STATES[chip.state] || "pending" : "pending";
          const c = stateColors(st);
          const skills = chip ? state.skillMatches[chip.id]?.skills || [] : [];
          const hasSkills = skills.length > 0;
          return (
            <div
              key={`chip-${i}`}
              className="absolute rounded-md border flex flex-col justify-center gap-0.5 px-3"
              style={{ left: p.x, top: p.y, width: boxW - 20, height: hasSkills ? 46 : 32, borderColor: c.ring, background: c.fill }}
            >
              <div className="flex items-center gap-1.5">
                <Bot size={11} style={{ color: c.text }} />
                <span
                  className="text-[10.5px] font-mono truncate"
                  style={{ color: chip ? "#E6E9EF" : "#5C6376" }}
                  title={chip ? `${chip.type} @ ${chip.url}` : "idle"}
                >
                  {chip ? `${chip.type || "finding"} · ${chip.state}` : "idle"}
                </span>
              </div>
              {hasSkills && (
                <div className="flex items-center gap-1 flex-wrap">
                  {skills.slice(0, 3).map((sk) => (
                    <span
                      key={sk.id}
                      className="px-1 rounded border border-ok/40 text-ok text-[9px] font-mono truncate"
                      title={`${sk.name || sk.id} · trigger: ${sk.trigger}`}
                    >
                      {sk.name || sk.id}
                    </span>
                  ))}
                  {skills.length > 3 && (
                    <span className="text-dim text-[9px] font-mono">+{skills.length - 3}</span>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
      <div className="mt-2 text-[11px] font-mono text-dim">
        {state.verifications.length} finding(s) through verification
      </div>
    </div>
  );
}
