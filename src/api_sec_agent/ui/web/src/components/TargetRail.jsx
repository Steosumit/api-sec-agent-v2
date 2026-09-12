import { useState } from "react";
import { Link2, User, Lock, Play, Loader2 } from "lucide-react";
import { startScan } from "../store";

export default function TargetRail({ state }) {
  const [url, setUrl] = useState("http://localhost:3000");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const locked = state.running;
  const canStart = state.ws === "open" && !state.running && url.trim().length > 0;

  return (
    <div className="p-5 border-b border-line space-y-3">
      <div className="text-[10px] uppercase tracking-wider text-muted font-mono mb-2">Target</div>

      <label className="flex items-center gap-2 bg-surface border border-line rounded-md px-2.5 py-2">
        <Link2 size={13} className="text-muted shrink-0" />
        <input
          disabled={locked}
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          className="bg-transparent text-[12px] font-mono w-full outline-none placeholder:text-faint disabled:opacity-60"
          placeholder="API base URL"
        />
      </label>
      <label className="flex items-center gap-2 bg-surface border border-line rounded-md px-2.5 py-2">
        <User size={13} className="text-muted shrink-0" />
        <input
          disabled={locked}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          className="bg-transparent text-[12px] font-mono w-full outline-none placeholder:text-faint disabled:opacity-60"
          placeholder="Email / username"
        />
      </label>
      <label className="flex items-center gap-2 bg-surface border border-line rounded-md px-2.5 py-2">
        <Lock size={13} className="text-muted shrink-0" />
        <input
          disabled={locked}
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="bg-transparent text-[12px] font-mono w-full outline-none placeholder:text-faint disabled:opacity-60"
          placeholder="Password"
        />
      </label>

      <button
        onClick={() => startScan(url.trim(), username.trim(), password)}
        disabled={!canStart}
        className={`w-full mt-1 flex items-center justify-center gap-1.5 text-[12px] font-semibold rounded-md py-2 transition
          ${state.running
            ? "bg-surface border border-line text-accent cursor-wait"
            : "bg-accent text-ink hover:brightness-110 disabled:opacity-40 disabled:cursor-not-allowed"}`}
      >
        {state.running ? (
          <><Loader2 size={13} className="animate-spin" /> Scanning…</>
        ) : (
          <><Play size={13} /> {state.started ? "Start new scan" : "Start scan"}</>
        )}
      </button>

      {state.error && (
        <div className="text-[11px] font-mono text-bad leading-relaxed">error: {state.error}</div>
      )}
    </div>
  );
}
