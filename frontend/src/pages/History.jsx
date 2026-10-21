import { History as HistoryIcon, Sparkles } from "lucide-react";
import { api } from "../api.js";
import { usePoll } from "../lib/hooks.js";
import { navigate } from "../lib/router.js";
import { timeAgo } from "../lib/format.js";
import { Empty, Spinner, Pill } from "../components/primitives.jsx";

function Outcome({ job }) {
  if (job.status !== "completed") return <Pill tone={job.status === "failed" ? "crit" : "accent"}>{job.status}</Pill>;
  const v = job.outcome?.verdicts || {};
  if (!job.outcome?.drivers) return <span className="muted sm">no drivers</span>;
  if (v.vulnerable) return <Pill tone="crit">{v.vulnerable} vulnerable</Pill>;
  if (v.inconclusive) return <Pill tone="warn">{v.inconclusive} to review</Pill>;
  return <Pill tone="ok">all clear</Pill>;
}

export default function History() {
  const { data: jobs, loading, offline } = usePoll((o) => api.jobs(100, o), { interval: 4000 });

  return (
    <div className="page">
      <header className="page-head">
        <h1>Scan history</h1>
        <p className="lede">Every scan is stored. Open one to see its drivers and evidence again.</p>
      </header>
      {loading && !jobs && <Spinner label="Loading…" />}
      {offline && !jobs && <Empty icon={HistoryIcon} title="Server unreachable">Start it with <code>guardian serve</code>.</Empty>}
      {jobs && jobs.length === 0 && <Empty icon={HistoryIcon} title="No scans yet">Run your first scan from the Scan page.</Empty>}
      {jobs && jobs.length > 0 && (
        <div className="history-list">
          {jobs.map((j) => (
            <button key={j.id} className="history-row" onClick={() => navigate({ page: "job", job: j.id })}>
              <div className="hr-main">
                <span className="hr-name" title={j.input_path}>{j.input_name}</span>
                <span className="hr-meta">
                  <span className={`mode-tag mode-${j.mode}`}>{j.mode}</span>
                  {j.options?.ai && <span className="mode-tag ai"><Sparkles size={10} /> AI</span>}
                  <span>{j.outcome?.drivers ? `${j.outcome.drivers} driver${j.outcome.drivers > 1 ? "s" : ""}` : ""}</span>
                  <span>{timeAgo(j.created)}</span>
                </span>
              </div>
              <Outcome job={j} />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
