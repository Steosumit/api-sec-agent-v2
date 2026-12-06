import {
  Radar, GitBranch, Swords, ShieldCheck, BadgeCheck, FileText,
  Cpu, Wrench, Network, ShieldAlert, ScrollText, Sparkles,
} from "lucide-react";

// Pipeline stages — order matters, it's a real sequence (DESIGN.md).
// `node` is the backend LangGraph node that drives this stage.
// sanity + verify are both driven by `secondary_testing`: the stage flips
// from sanity to verify on the first verifier verdict event.
export const STAGES = [
  { id: "discovery", label: "Discovery", sub: "Mapping endpoints", icon: Radar, node: "discovery" },
  { id: "workflow", label: "Sequence workflow", sub: "Human review", icon: GitBranch, hitl: true, node: "sequencing" },
  { id: "primary", label: "Primary testing", sub: "Attack agent", icon: Swords, node: "primary_testing" },
  { id: "sanity", label: "Sanity check", sub: "Secondary agent", icon: ShieldCheck, node: "secondary_testing" },
  { id: "verify", label: "Verification", sub: "Confirming findings", icon: BadgeCheck, node: "secondary_testing" },
  { id: "report", label: "Report", sub: "Preparing output", icon: FileText, node: "reporting" },
];

export const STAGE_IDS = STAGES.map((s) => s.id);

// backend node name → stage it activates on node_started
export const NODE_TO_STAGE = {
  discovery: "discovery",
  sequencing: "workflow",
  primary_testing: "primary",
  secondary_testing: "sanity",
  reporting: "report",
};

export const TABS = [
  { id: "discovery", label: "Discovery", icon: Radar },
  { id: "llm", label: "LLM calls", icon: Cpu },
  { id: "tool", label: "Tool calls", icon: Wrench },
  { id: "skills", label: "Skills", icon: Sparkles },
  { id: "graph", label: "Agent graph", icon: Network },
  { id: "findings", label: "Findings", icon: ShieldAlert },
  { id: "report", label: "Report", icon: ScrollText },
];

// Agent spawn hierarchy — mirrors graph.py. col = generation depth, row = vertical slot.
// `stage` links the agent box to a UI stage for live coloring.
export const AGENT_TREE = [
  { id: "orchestrator", label: "Orchestrator", role: "coordinates pipeline", col: 0, row: 1.5, parent: null, stage: null },
  { id: "discovery-agent", label: "Discovery agent", role: "maps endpoints", col: 1, row: 0, parent: "orchestrator", stage: "discovery" },
  { id: "planner", label: "Planner", role: "drafts sequence", col: 1, row: 1, parent: "orchestrator", stage: "workflow" },
  { id: "primary-agent", label: "Primary agent", role: "runs attacks", col: 1, row: 2, parent: "orchestrator", stage: "primary" },
  { id: "sanity-agent", label: "Sanity agent", role: "re-checks results", col: 1, row: 3, parent: "orchestrator", stage: "sanity" },
  { id: "verifier-agent", label: "Verifier agent", role: "confirms findings", col: 1, row: 4, parent: "orchestrator", stage: "verify" },
  { id: "report-agent", label: "Report agent", role: "writes output", col: 1, row: 5, parent: "orchestrator", stage: "report" },
];

// verification chips shown as the verifier agent's spawned workers
export const MAX_VERIFY_SLOTS = 4;
