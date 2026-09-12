const COLORS = {
  done: "bg-ok",
  active: "bg-accent",
  pending: "bg-edge",
  hitl: "bg-hitl",
  error: "bg-bad",
};

export default function StatusDot({ state = "pending" }) {
  return (
    <span className="relative flex h-2.5 w-2.5">
      {state === "active" && (
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-accent opacity-60" />
      )}
      <span className={`relative inline-flex rounded-full h-2.5 w-2.5 ${COLORS[state] || COLORS.pending}`} />
    </span>
  );
}

// shared stage→color mapping (agent graph, feeds)
export function stateColors(state) {
  return {
    done: { ring: "#4FB286", text: "#4FB286", fill: "#4FB28615" },
    active: { ring: "#E8A33D", text: "#E8A33D", fill: "#E8A33D15" },
    hitl: { ring: "#5B8DEF", text: "#5B8DEF", fill: "#5B8DEF15" },
    error: { ring: "#E15554", text: "#E15554", fill: "#E1555415" },
    pending: { ring: "#232838", text: "#5C6376", fill: "#12161F" },
  }[state] || { ring: "#232838", text: "#5C6376", fill: "#12161F" };
}
