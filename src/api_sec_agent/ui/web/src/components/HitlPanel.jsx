import { useState } from "react";
import { GitBranch, Check, PencilLine, Keyboard, CornerDownLeft } from "lucide-react";
import { answerPrompt } from "../store";

// Blocking blue callout for human-in-the-loop checkpoints (DESIGN.md).
// Two variants:
//  • sequencing — structured sequence picker built from `sequences_deduced`
//  • generic    — free-text answer (login credentials, 401 auth retry, …)
export default function HitlPanel({ state }) {
  const prompt = state.prompt;
  const [answer, setAnswer] = useState("");
  if (!prompt) return null;

  const isSequencing = state.activeStage === "workflow" && state.sequences?.sequences?.length > 0;

  const submit = (value) => {
    setAnswer("");
    answerPrompt(value);
  };

  return (
    <div className="mx-6 mt-5 border border-hitl/40 bg-hitl/[0.06] rounded-lg p-4 shrink-0 max-h-[45%] overflow-y-auto">
      <div className="flex items-center gap-2 text-[12px] font-semibold text-hitl font-mono mb-2">
        <GitBranch size={13} /> HUMAN REVIEW REQUIRED
      </div>

      {isSequencing ? (
        <>
          <p className="text-[12.5px] text-soft mb-3 leading-relaxed">
            The agent drafted {state.sequences.count ?? state.sequences.sequences.length} workflow sequence(s)
            from the discovered endpoints. Pick one to begin primary testing, or provide your own.
          </p>
          <div className="space-y-2 mb-3">
            {state.sequences.sequences.map((seq, i) => (
              <div key={i} className="border border-line bg-panel rounded-md p-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-[12.5px] font-medium text-fg truncate">{seq.name}</div>
                    <div className="text-[11px] text-dim mt-0.5 line-clamp-2">{seq.reasoning}</div>
                  </div>
                  <button
                    onClick={() => submit(String(i + 1))}
                    className="flex items-center gap-1.5 bg-hitl text-white text-[12px] font-medium rounded-md px-3 py-1.5 hover:brightness-110 shrink-0"
                  >
                    <Check size={13} /> Approve
                  </button>
                </div>
                <div className="mt-2 space-y-0.5 font-mono text-[11px] text-mute">
                  {seq.steps.map((st, j) => (
                    <div key={j} className="flex gap-2 truncate">
                      <span className="text-faint w-4 shrink-0">{j + 1}</span>
                      <span className="text-hitl w-12 shrink-0">{st.method}</span>
                      <span className="truncate">{st.url}</span>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div className="flex gap-2">
            <button
              onClick={() => submit("e")}
              className="flex items-center gap-1.5 border border-line text-soft text-[12px] font-medium rounded-md px-3 py-1.5 hover:border-edge"
            >
              <PencilLine size={13} /> Edit sequence
            </button>
            <button
              onClick={() => submit("c")}
              className="flex items-center gap-1.5 border border-line text-soft text-[12px] font-medium rounded-md px-3 py-1.5 hover:border-edge"
            >
              <Keyboard size={13} /> Custom sequence
            </button>
          </div>
        </>
      ) : (
        <>
          <pre className="text-[12px] text-soft mb-3 leading-relaxed whitespace-pre-wrap font-mono max-h-48 overflow-y-auto">
            {prompt.text}
          </pre>
          <div className="flex gap-2">
            <input
              autoFocus
              value={answer}
              onChange={(e) => setAnswer(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && answer.trim() && submit(answer.trim())}
              className="flex-1 bg-panel border border-line rounded-md px-3 py-1.5 text-[12px] font-mono outline-none placeholder:text-faint focus:border-hitl"
              placeholder="Type your answer…"
            />
            <button
              onClick={() => answer.trim() && submit(answer.trim())}
              className="flex items-center gap-1.5 bg-hitl text-white text-[12px] font-medium rounded-md px-3 py-1.5 hover:brightness-110"
            >
              <CornerDownLeft size={13} /> Send
            </button>
          </div>
        </>
      )}
    </div>
  );
}
