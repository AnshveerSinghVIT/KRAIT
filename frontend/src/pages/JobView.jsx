import { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { ArrowLeft, Download, Search, Sparkles, XCircle, PackageOpen, ChevronRight, Terminal } from "lucide-react";
import { api } from "../api.js";
import { useJob } from "../lib/hooks.js";
import { navigate } from "../lib/router.js";
import { DEPTHS, VERDICT, VERDICT_COLOR, VERDICT_ORDER } from "../lib/knowledge.js";
import { duration, dateTime } from "../lib/format.js";
import { Empty, Spinner, VerdictPill } from "../components/primitives.jsx";
import { DriverPanel } from "../components/DriverPanel.jsx";
import { Radar } from "../components/Radar.jsx";
import { HexMap } from "../components/HexMap.jsx";
import { BarRows } from "../components/charts.jsx";
import { CountUp, useSpotlight } from "../components/fx.jsx";

const STEPS = ["Received", "Unpack", "Analyse", "Verdict"];
const STEP_OF = { queued: 0, discovery: 1, static_analysis: 2, deep_analysis: 2, done: 3 };

function levelOf(job) {
  if (!job) return DEPTHS[1];
  if (job.mode !== "deep") return DEPTHS[0];
  return job.options?.ai ? DEPTHS[2] : DEPTHS[1];
}

function useElapsed(since) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(t);
  }, []);
  return since ? Math.max(0, now - since) : 0;
}

const clock = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

function LiveScene({ job, events }) {
  const p = job?.stats?.progress;
  const at = STEP_OF[job?.stage] ?? 0;
  const elapsed = useElapsed(job?.created);
  const [showLog, setShowLog] = useState(false);
  const total = p?.total ?? job?.stats?.discovery?.drivers ?? 0;
  return (
    <section className="live">
      <Radar total={total} done={p?.done ?? 0} />
      <div className="live-side">
        <ol className="rail">
          {STEPS.map((s, i) => (
            <li key={s} className={i < at ? "done" : i === at ? "now" : ""}>
              <span className="rail-dot" /><span>{s}</span>
            </li>
          ))}
        </ol>
        <div className="live-now">
          <span className="eyebrow">{p ? `Driver ${Math.min(p.done + 1, p.total)} of ${p.total}` : "Preparing"}</span>
          <AnimatePresence mode="wait">
            <motion.span key={p?.current || "prep"} className="live-name"
              initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }}>
              {p?.current || "Unpacking input"}
            </motion.span>
          </AnimatePresence>
          <span className="live-meta">
            <span className="mono">{clock(elapsed)}</span>
            {p?.deep && <span>· tracing code paths</span>}
          </span>
          {p && (
            <div className="live-bar"><motion.span animate={{ width: `${Math.max(4, (p.done / Math.max(p.total, 1)) * 100)}%` }} /></div>
          )}
        </div>
        <button className="log-toggle" onClick={() => setShowLog(!showLog)} aria-expanded={showLog}>
          <Terminal size={13} /> {showLog ? "Hide" : "Show"} activity log
        </button>
        <AnimatePresence>
          {showLog && (
            <motion.ol className="log" initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }}
              exit={{ height: 0, opacity: 0 }} aria-live="polite">
              {events.slice(-10).map((e) => <li key={e.id} className={`ev-${e.level}`}>{e.message}</li>)}
            </motion.ol>
          )}
        </AnimatePresence>
      </div>
    </section>
  );
}

function counts(drivers) {
  const c = { vulnerable: 0, inconclusive: 0, not_vulnerable: 0 };
  for (const d of drivers) if (d.verdict?.verdict in c) c[d.verdict.verdict] += 1;
  return c;
}

function VerdictHero({ c, total }) {
  const main = c.vulnerable ? "vulnerable" : c.inconclusive ? "inconclusive" : "not_vulnerable";
  const n = main === "not_vulnerable" ? total : c[main];
  const label = {
    vulnerable: `vulnerable driver${n === 1 ? "" : "s"}`,
    inconclusive: `driver${n === 1 ? "" : "s"} to review`,
    not_vulnerable: `driver${n === 1 ? "" : "s"} cleared`,
  }[main];
  return (
    <div className="vhero" style={{ "--vc": VERDICT_COLOR[main] }}>
      <span className="vhero-num"><CountUp value={n} /></span>
      <div className="vhero-text">
        <span className="vhero-label">{label}</span>
        <span className="vhero-sub">
          {c.vulnerable} vulnerable · {c.inconclusive} to review · {c.not_vulnerable} cleared · out of {total}
        </span>
      </div>
    </div>
  );
}

// Mini radial gauge for a 0..100 score.
function ScoreRing({ score = 0, color }) {
  const r = 15;
  const c = 2 * Math.PI * r;
  const len = (Math.min(100, Math.max(0, score)) / 100) * c;
  return (
    <svg width="40" height="40" viewBox="0 0 40 40" className="score-ring" aria-hidden="true">
      <circle cx="20" cy="20" r={r} className="sr-track" />
      <motion.circle cx="20" cy="20" r={r} fill="none" stroke={color} strokeWidth="3" strokeLinecap="round"
        transform="rotate(-90 20 20)" strokeDasharray={c}
        initial={{ strokeDashoffset: c }} animate={{ strokeDashoffset: c - len }}
        transition={{ duration: 0.9, ease: [0.22, 1, 0.36, 1] }} />
      <text x="20" y="24" textAnchor="middle" className="sr-num">{score}</text>
    </svg>
  );
}

function DriverRow({ d, i, onOpen, active }) {
  const ref = useSpotlight();
  const a = d.assessment || {};
  const v = d.verdict?.verdict;
  const top = (a.findings || [])[0];
  return (
    <motion.button ref={ref} className={`drow${active ? " on" : ""}`} onClick={() => onOpen(d)}
      initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}
      transition={{ delay: Math.min(i, 12) * 0.035, duration: 0.3 }}>
      <ScoreRing score={a.risk_score ?? 0} color={VERDICT_COLOR[v] || "#64748b"} />
      <span className="drow-main">
        <span className="drow-name">{d.name}</span>
        <span className="drow-top">{top ? top.title : "No catalogued capabilities"}</span>
      </span>
      <VerdictPill verdict={v} />
      <ChevronRight size={16} className="drow-go" />
    </motion.button>
  );
}

export default function JobView({ jobId, driverId }) {
  const { job, events, report, error } = useJob(jobId);
  const drivers = report?.driver_assessments || [];
  const sorted = useMemo(() => [...drivers].sort((a, b) => {
    const r = VERDICT_ORDER.indexOf(a.verdict?.verdict) - VERDICT_ORDER.indexOf(b.verdict?.verdict);
    return r || (b.assessment?.risk_score ?? 0) - (a.assessment?.risk_score ?? 0);
  }), [drivers]);
  const selected = sorted.find((d) => d.artifact_id === driverId) || null;
  const level = levelOf(job);
  const running = job && job.status !== "completed" && job.status !== "failed";
  const c = counts(drivers);
  const aiDecisions = report?.summary?.verdict_sources?.llm || 0;
  const ruleFallbacks = Math.max(0, drivers.length - aiDecisions);
  const aiModel = sorted.find((d) => d.verdict?.source === "llm")?.verdict?.model
    || (job?.stats?.analysis?.ai_provider && job?.stats?.analysis?.ai_model
      ? `${job.stats.analysis.ai_provider}:${job.stats.analysis.ai_model}` : "Gemini");
  const aiModelLabel = aiModel.replace(/^gemini:/, "");
  const ghidraFailures = job?.stats?.analysis?.ghidra_failures || 0;
  const open = (d) => navigate({ page: "job", job: jobId, driver: d.artifact_id });

  const titles = {};
  for (const d of sorted) for (const f of d.assessment?.findings || []) titles[f.category] = f.title;
  const caps = Object.entries(report?.summary?.metrics?.findings_by_category || {}).slice(0, 6)
    .map(([k, v]) => ({ label: titles[k] || k.replace(/_/g, " "), value: v, tone: "accent" }));

  return (
    <div className={`jobview${selected ? " with-panel" : ""}`} style={{ "--a": level.a, "--b": level.b }}>
      <div className="jv-main">
        <div className="jv-bar">
          <button className="ghost-btn" onClick={() => navigate({ page: "scan" })}><ArrowLeft size={15} /> New scan</button>
          {report && (
            <a className="ghost-btn" href={api.reportMarkdownUrl(jobId)} target="_blank" rel="noreferrer">
              <Download size={15} /> Report
            </a>
          )}
        </div>

        <header className="jv-head">
          <span className="level-tag">{level.label}{job?.options?.ai && <Sparkles size={11} />}</span>
          <h1 className="jv-title">{job?.input_name || "Scan"}</h1>
          <span className="jv-sub">
            {job && dateTime(job.created)}
            {report?.job?.stats?.duration_s != null && <> · {duration(report.job.stats.duration_s)}</>}
          </span>
        </header>

        {!job && !error && <Spinner label="Loading scan…" />}
        {!job && error && (
          error.status === 404
            ? <Empty icon={Search} title="Scan not found">This link points to a scan that does not exist on this server. <a href="#/history">Browse history</a>.</Empty>
            : <p className="form-error" role="alert">{error.message} Retrying…</p>
        )}
        {job?.status === "failed" && (
          <div className="failed"><XCircle size={20} /><div><strong>Scan failed</strong><span>{job.error || "Unknown error."}</span></div></div>
        )}
        {running && <LiveScene job={job} events={events} />}
        {!running && report && job?.options?.ai && (
          <section className="ai-brief" aria-label="AI analysis summary">
            <div className="ai-brief-mark"><Sparkles size={17} /></div>
            <div className="ai-brief-copy">
              <span className="eyebrow">Deep analysis · {aiModelLabel}</span>
              <strong>Ghidra paths, weighed by Gemini</strong>
              <span>Every verdict links back to the evidence used. Open a driver to inspect its paths and citations.</span>
            </div>
            <div className="ai-brief-stat"><strong>{aiDecisions}<i>/{drivers.length}</i></strong><span>AI decisions</span></div>
            <div className="ai-brief-stat"><strong>{c.inconclusive}</strong><span>need review</span></div>
            <div className={`ai-brief-health${ghidraFailures ? " warn" : ""}`}>
              <span className="ai-health-dot" />
              <span>{ghidraFailures ? `Ghidra failed on ${ghidraFailures}` : "Ghidra analysis complete"}</span>
            </div>
            {ruleFallbacks > 0 && <span className="ai-brief-foot">{ruleFallbacks} rule-based fallback{ruleFallbacks === 1 ? "" : "s"} · marked on each driver</span>}
          </section>
        )}

        {report && (sorted.length === 0 ? (
          <Empty icon={PackageOpen} title="No kernel drivers found">
            The input was unpacked, but nothing in it loads as a Windows kernel driver.
          </Empty>
        ) : (
          <>
            <section className="results-top">
              <div className="results-left">
                <VerdictHero c={c} total={sorted.length} />
                {caps.length > 0 && (
                  <div className="caps">
                    <span className="eyebrow">Capabilities found</span>
                    <BarRows rows={caps} />
                  </div>
                )}
              </div>
              <div className="results-map">
                <HexMap drivers={sorted} selected={driverId} onSelect={open} />
                <div className="legend">
                  {VERDICT_ORDER.map((v) => (
                    <span key={v}><i style={{ background: VERDICT_COLOR[v] }} />{VERDICT[v].label}</span>
                  ))}
                  <span className="muted">· brighter = higher risk</span>
                </div>
              </div>
            </section>

            <section className="dlist" aria-label="Drivers ranked by verdict">
              <span className="eyebrow">Drivers · ranked</span>
              {sorted.map((d, i) => (
                <DriverRow key={d.artifact_id} d={d} i={i} onOpen={open} active={d.artifact_id === driverId} />
              ))}
            </section>
          </>
        ))}
      </div>

      <AnimatePresence>
        {selected && (
          <DriverPanel key={selected.artifact_id} driver={selected}
            onClose={() => navigate({ page: "job", job: jobId })} />
        )}
      </AnimatePresence>
    </div>
  );
}
