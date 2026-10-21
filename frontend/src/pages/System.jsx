import { CheckCircle2, XCircle, Cpu, Sparkles, Boxes, FileSearch } from "lucide-react";
import { api } from "../api.js";
import { usePoll } from "../lib/hooks.js";
import { Spinner } from "../components/primitives.jsx";

function Capability({ icon: Icon, name, ok, detail, okText = "Ready", offText = "Not available" }) {
  return (
    <div className={`cap-row ${ok ? "ok" : "off"}`}>
      <Icon size={18} strokeWidth={1.6} />
      <div className="cap-main">
        <span className="cap-name">{name}</span>
        {detail && <span className="cap-detail">{detail}</span>}
      </div>
      <span className="cap-state">
        {ok ? <CheckCircle2 size={16} /> : <XCircle size={16} />} {ok ? okText : offText}
      </span>
    </div>
  );
}

export default function System() {
  const { data: cfg, loading } = usePoll((o) => api.config(o), { interval: 10000 });
  if (loading && !cfg) return <div className="page"><Spinner label="Reading configuration…" /></div>;

  return (
    <div className="page">
      <header className="page-head">
        <h1>System</h1>
        <p className="lede">What this KRAIT server can do. Deep + AI combines Ghidra code paths with evidence-cited Gemini verdicts.</p>
      </header>
      <div className="cap-list">
        <Capability icon={FileSearch} name="Static analysis & YARA" ok detail="Always available" />
        <Capability icon={Cpu} name="Deep code-path analysis (Ghidra)" ok={cfg?.ghidra_available}
          detail={cfg?.ghidra_available ? cfg.ghidra_home : "Install Ghidra into tools/ or set GHIDRA_HOME"} />
        <Capability icon={Sparkles} name="Evidence-cited AI verdict" ok={cfg?.ai_available}
          detail={cfg?.ai_available
            ? `${cfg.ai_provider}: ${cfg.ai_model}`
            : cfg?.ai_unavailable_reason || "Add a Gemini API key to enable AI verdicts."} />
        <Capability icon={Boxes} name="Archive extraction (7-Zip)" ok={!!cfg?.sevenzip}
          detail={cfg?.sevenzip || "Optional — needed for some installer formats"}
          offText="Limited" />
      </div>
      {cfg && (
        <div className="sys-grid">
          <div><span className="k">CPU cores</span><span>{cfg.resources?.physical_cpus} physical / {cfg.resources?.logical_cpus} logical</span></div>
          <div><span className="k">Memory budget</span><span>{cfg.memory_budget_gb} GB</span></div>
          <div><span className="k">Ghidra workers</span><span>{cfg.ghidra_workers ?? "—"}</span></div>
          <div><span className="k">Rules directory</span><span className="mono">{cfg.yara_rules_dir}</span></div>
        </div>
      )}
    </div>
  );
}
