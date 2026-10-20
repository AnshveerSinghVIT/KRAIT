import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api.js";
import Accuracy from "./Accuracy.jsx";
import Metrics from "./Metrics.jsx";
import { Counter, VERDICT_ICON, VERDICT_LABEL } from "./charts.jsx";

// Table order: verdicts that need attention first.
const VERDICT_RANK = { vulnerable: 0, inconclusive: 1, not_vulnerable: 2 };
const EVIDENCE_PREVIEW = 5;

// The pipeline, as the backend reports it (job.stage). Shown as a stepper so a
// running scan says what it is doing rather than only that it is busy.
const STAGES = [
  ["discovery", "Discovery", "unpacking and hashing"],
  ["analysis", "Analysis", "imports, capabilities, YARA"],
  ["verdict", "Verdict", "evidence-cited decision"],
];

function stageIndex(stage) {
  if (!stage || stage === "queued") return -1;
  if (stage === "discovery") return 0;
  if (stage === "static_analysis" || stage === "deep_analysis") return 1;
  if (stage === "done") return 3;
  return 2;
}

function fmtTime(seconds) {
  if (!seconds) return "";
  return new Date(seconds * 1000).toLocaleString(undefined, {
    day: "numeric", month: "short", hour: "2-digit", minute: "2-digit",
  });
}

/* ---- theme -------------------------------------------------------- */

// Light stays the default; the choice is remembered per browser. Stored on the
// documentElement so the stylesheet's [data-theme] scope wins over OS dark.
function useTheme() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem("guardian-theme") || "light";
    } catch {
      return "light"; // private mode / blocked storage: fall back, never throw
    }
  });
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("guardian-theme", theme);
    } catch {
      /* not worth surfacing: the theme still applies for this session */
    }
  }, [theme]);
  return [theme, () => setTheme((t) => (t === "dark" ? "light" : "dark"))];
}

/* ---- selection in the URL ----------------------------------------- */

// Selection lives in the URL hash (#/job/<id>/driver/<id>) so a reload or the
// back button keeps your place. #/accuracy is the one non-scan view.
function readHash() {
  if (window.location.hash.startsWith("#/accuracy")) return { view: "accuracy" };
  // The id classes exclude '?' so the ?tab= suffix cannot be swallowed into
  // the job id — which silently turned the report request into a job request.
  const m = window.location.hash.match(/^#\/job\/([^/?]+)(?:\/driver\/([^/?]+))?(?:\?tab=(\w+))?/);
  return {
    view: "triage",
    job: m ? m[1] : null,
    driver: m && m[2] ? m[2] : null,
    tab: (m && m[3]) || "drivers",
  };
}

function writeHash(job, driver, tab = "drivers") {
  const next = job
    ? `#/job/${job}${driver ? `/driver/${driver}` : ""}${tab !== "drivers" ? `?tab=${tab}` : ""}`
    : "#/";
  if (window.location.hash !== next) window.location.hash = next;
}

function Badge({ kind, children }) {
  return <span className={`badge badge-${kind}`}>{children}</span>;
}

/* ---- sidebar ------------------------------------------------------ */

function DropZone({ file, onFile }) {
  const [over, setOver] = useState(false);
  const input = useRef(null);
  return (
    <div
      className={`dropzone${over ? " over" : ""}${file ? " has-file" : ""}`}
      role="button"
      tabIndex={0}
      onClick={() => input.current?.click()}
      onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current?.click()}
      onDragOver={(e) => { e.preventDefault(); setOver(true); }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
      }}
    >
      <input ref={input} type="file" hidden onChange={(e) => onFile(e.target.files[0] || null)} />
      {file ? (
        <>
          <strong className="dz-name" title={file.name}>{file.name}</strong>
          <span className="muted">{(file.size / 1024).toFixed(0)} KB · click to change</span>
        </>
      ) : (
        <>
          <span className="dz-icon" aria-hidden="true">⤓</span>
          <strong>Drop a driver, package or archive</strong>
          <span className="muted">or click to browse (.sys, .zip, .cab, .msi, .exe…)</span>
        </>
      )}
    </div>
  );
}

function ScanForm({ onStarted, ghidraAvailable }) {
  const [tab, setTab] = useState("upload");
  const [path, setPath] = useState("");
  const [file, setFile] = useState(null);
  const [mode, setMode] = useState("fast");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(e) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const { job_id } =
        tab === "upload" ? await api.scanUpload(file, mode) : await api.scanPath(path, mode);
      onStarted(job_id);
      setPath("");
      setFile(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const ready = tab === "upload" ? !!file : path.trim().length > 0;

  return (
    <form className="scan-form" onSubmit={submit}>
      <div className="segmented" role="tablist">
        <button type="button" className={tab === "upload" ? "on" : ""} onClick={() => setTab("upload")}>
          Upload file
        </button>
        <button type="button" className={tab === "path" ? "on" : ""} onClick={() => setTab("path")}>
          Server path
        </button>
      </div>

      {tab === "upload" ? (
        <DropZone file={file} onFile={setFile} />
      ) : (
        <label className="field">
          <span>File or folder on the server</span>
          <input
            type="text"
            placeholder={"C:\\samples\\drivers"}
            value={path}
            onChange={(e) => setPath(e.target.value)}
          />
        </label>
      )}

      <label className="field">
        <span>Analysis depth</span>
        <select value={mode} onChange={(e) => setMode(e.target.value)}>
          <option value="fast">Fast: static + YARA</option>
          <option value="deep">Deep: + Ghidra code paths</option>
        </select>
      </label>
      {mode === "deep" && !ghidraAvailable && (
        <p className="hint warn">Ghidra was not found; deep scans will fall back to static analysis.</p>
      )}

      <button className={`primary${busy ? " busy" : ""}`} disabled={!ready || busy}>
        {busy ? "Starting…" : "Start scan"}
      </button>
      {error && <p className="hint error">{error}</p>}
    </form>
  );
}

// One-line result for the scan list: the most important verdict count first.
function Outcome({ outcome }) {
  if (!outcome) return null;
  const v = outcome.verdicts || {};
  const n = outcome.drivers;
  if (!n) return <span className="muted">no drivers found</span>;
  const parts = [];
  if (v.vulnerable) parts.push(<span key="v" className="chip verdict-vulnerable">{v.vulnerable} vulnerable</span>);
  if (v.inconclusive) parts.push(<span key="i" className="chip verdict-inconclusive">{v.inconclusive} inconclusive</span>);
  if (!v.vulnerable && !v.inconclusive && v.not_vulnerable) {
    parts.push(<span key="n" className="chip verdict-not_vulnerable">all clear</span>);
  }
  return (
    <>
      {parts}
      <span>{n} driver{n === 1 ? "" : "s"}</span>
    </>
  );
}

function JobList({ jobs, selected, onSelect }) {
  if (!jobs.length) return <p className="empty">No scans yet.</p>;
  return (
    <ul className="job-list">
      {jobs.map((j, i) => (
        <li key={j.id} style={{ "--delay": `${Math.min(i, 8) * 35}ms` }}>
          <button className={j.id === selected ? "job on" : "job"} onClick={() => onSelect(j.id)}>
            <span className="job-name" title={j.input_path}>{j.input_name}</span>
            <span className="job-meta">
              {j.status === "completed" ? <Outcome outcome={j.outcome} /> : <Badge kind={j.status}>{j.status}</Badge>}
            </span>
            <span className="job-meta">
              <span className={`mode mode-${j.mode}`}>{j.mode}</span>
              <span>{fmtTime(j.created)}</span>
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

/* ---- main pane ---------------------------------------------------- */

/** Live scan progress: which stage, plus the event log the backend emits. */
function Progress({ job, events }) {
  const current = stageIndex(job.stage);
  const failed = job.status === "failed";
  return (
    <div className="progress">
      <ol className="stepper">
        {STAGES.map(([key, label, detail], i) => {
          const state = failed && i === current ? "failed"
            : i < current ? "done" : i === current ? "active" : "todo";
          return (
            <li key={key} className={`step step-${state}`}>
              <span className="step-dot" aria-hidden="true">
                {state === "done" ? "✓" : state === "failed" ? "✕" : i + 1}
              </span>
              <span className="step-text">
                <strong>{label}</strong>
                <span className="muted">{detail}</span>
              </span>
            </li>
          );
        })}
      </ol>
      <div className="progress-head">
        <Badge kind={job.status}>{job.status}</Badge>
        <span className="muted">{job.stage}</span>
      </div>
      <ol className="event-log">
        {events.slice(-12).map((e) => (
          <li key={e.id} className={`ev-${e.level}`}>{e.message}</li>
        ))}
      </ol>
    </div>
  );
}

function sortDrivers(drivers) {
  return [...drivers].sort((x, y) => {
    const rx = VERDICT_RANK[x.verdict?.verdict] ?? 3;
    const ry = VERDICT_RANK[y.verdict?.verdict] ?? 3;
    if (rx !== ry) return rx - ry;
    return (y.assessment?.risk_score ?? -1) - (x.assessment?.risk_score ?? -1);
  });
}

const STATIC_RISK_HELP =
  "Capability score from imports, strings and code paths. The verdict is the final call: " +
  "a high score with an 'Inconclusive' verdict means dangerous capabilities exist but the " +
  "evidence does not show them exposed without protection.";

/** A verdict chip. The icon is not decoration: the amber and red status steps
 *  sit below 3:1 on a light surface, so the shape carries the state too. */
function VerdictChip({ verdict }) {
  if (!verdict) return <span className="chip">—</span>;
  return (
    <span className={`chip verdict-${verdict}`}>
      <span className="chip-icon" aria-hidden="true">{VERDICT_ICON[verdict]}</span>
      {VERDICT_LABEL[verdict] || verdict}
    </span>
  );
}

function DriverTable({ drivers, selected, onSelect }) {
  if (!drivers.length) return <p className="empty">No kernel drivers were found in this input.</p>;
  return (
    <div className="table-wrap">
      <table className="drivers">
        <thead>
          <tr>
            <th>Driver</th>
            <th>Verdict</th>
            <th title={STATIC_RISK_HELP}>Static risk <span className="help" aria-hidden="true">?</span></th>
            <th className="num">Score</th>
            <th className="num">Findings</th>
          </tr>
        </thead>
        <tbody>
        {sortDrivers(drivers).map((d, i) => {
          const a = d.assessment || {};
          const v = d.verdict || {};
          return (
            <tr
              key={d.artifact_id}
              className={d.artifact_id === selected ? "on" : ""}
              style={{ "--delay": `${Math.min(i, 14) * 25}ms` }}
              onClick={() => onSelect(d.artifact_id)}
            >
              <td className="name" title={d.sha256}>{d.name}</td>
              <td><VerdictChip verdict={v.verdict} /></td>
              <td>
                <Badge kind={a.risk_band}>{a.risk_band || d.analysis_status}</Badge>
              </td>
              <td className="num">{a.risk_score ?? "—"}</td>
              <td className="num">{(a.findings || []).length}</td>
            </tr>
          );
        })}
        </tbody>
      </table>
      <p className="table-note">
        Sorted by verdict, then static score. <strong>Static risk</strong> rates capabilities; the{" "}
        <strong>verdict</strong> is the final call and also weighs whether those capabilities are
        reachable without protection.
      </p>
    </div>
  );
}

/* ---- drawer ------------------------------------------------------- */

// Cited items first, then code-path evidence, then the rest; long lists are
// collapsed so the drawer stays readable.
const KIND_ORDER = { ghidra: 0, yara: 1, import: 2, string: 3 };

function EvidenceList({ evidence, cited }) {
  const [all, setAll] = useState(false);
  const ordered = [...evidence].sort((x, y) =>
    (cited.has(y.id) - cited.has(x.id)) || ((KIND_ORDER[x.kind] ?? 9) - (KIND_ORDER[y.kind] ?? 9)));
  const shown = all ? ordered : ordered.slice(0, EVIDENCE_PREVIEW);
  return (
    <>
      <ul className="evidence">
        {shown.map((e) => (
          <li key={e.id} className={cited.has(e.id) ? "cited" : ""}>
            <code>{e.id}</code>
            <span className="ev-kind">{e.kind}</span>
            {cited.has(e.id) && <span className="ev-cited">cited</span>}
            <span>{e.detail}</span>
            {e.location && <span className="muted"> @ {e.location}</span>}
          </li>
        ))}
      </ul>
      {ordered.length > EVIDENCE_PREVIEW && (
        <button className="link more" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${ordered.length} evidence items`}
        </button>
      )}
    </>
  );
}

function Drawer({ driver, onClose }) {
  if (!driver) return null;
  const a = driver.assessment || {};
  const v = driver.verdict || {};
  const cited = new Set(v.cited_evidence_ids || []);
  // The LLM's per-finding notes, shown inside the matching finding.
  const notes = Object.fromEntries((v.per_finding || []).map((p) => [p.category, p.assessment]));
  return (
    <aside className="drawer" aria-label="Driver details">
      <header className="drawer-head">
        <div>
          <h2>{driver.name}</h2>
          <code className="sha">{driver.sha256}</code>
        </div>
        <button className="ghost" onClick={onClose} aria-label="Close details">✕</button>
      </header>

      <section className={`verdict-card verdict-${v.verdict}`}>
        <div className="verdict-line">
          <strong>
            <span className="chip-icon" aria-hidden="true">{VERDICT_ICON[v.verdict]}</span>
            {VERDICT_LABEL[v.verdict] || "No verdict"}
          </strong>
          {v.confidence != null && <span>confidence {Math.round(v.confidence * 100)}%</span>}
          <span className="muted">{v.source === "llm" ? `LLM · ${v.model}` : "deterministic"}</span>
        </div>
        <p>{v.rationale}</p>
        {v.fallback_reason && <p className="hint warn">Fallback: {v.fallback_reason}</p>}
      </section>

      <section>
        <h3>Summary</h3>
        <p>{a.summary}</p>
        <dl className="facts">
          <dt>Interface</dt>
          <dd>{a.exposes_interface ? "exposed to user mode" : "none found"}</dd>
          <dt>Protections</dt>
          <dd>{(a.protections || []).join(", ") || "none observed"}</dd>
          {(a.device_names || []).length > 0 && (
            <>
              <dt>Devices</dt>
              <dd>{a.device_names.slice(0, 4).join(", ")}</dd>
            </>
          )}
        </dl>
      </section>

      <section>
        <h3>Findings</h3>
        {(a.findings || []).length === 0 && <p className="empty">No catalogued capabilities.</p>}
        {(a.findings || []).map((f) => (
          <details key={f.category} className="finding" open={f.tier === "unprotected" || f.tier === "known_vulnerable"}>
            <summary>
              <span>{f.title}</span>
              <span className="finding-tags">
                <span className={`tier tier-${f.tier}`}>{f.tier.replace("_", " ")}</span>
                <Badge kind={f.severity}>{f.score}</Badge>
              </span>
            </summary>
            {notes[f.category] && <p className="llm-note">{notes[f.category]}</p>}
            <p className="muted">{f.rationale}</p>
            <EvidenceList evidence={f.evidence} cited={cited} />
          </details>
        ))}
      </section>

      {(driver.origins || []).length > 0 && (
        <section>
          <h3>Found at</h3>
          <ul className="origins">
            {driver.origins.map((chain, i) => (
              <li key={i}>{chain.map((c) => c.name).join(" → ")}</li>
            ))}
          </ul>
        </section>
      )}
    </aside>
  );
}

/* ---- landing ------------------------------------------------------ */

/** Shown before anything is selected. Carries the running totals so the first
 *  screen says what the tool has already looked at. */
function Landing({ stats }) {
  return (
    <div className="placeholder landing">
      <div className="landing-mark" aria-hidden="true">
        <span className="sweep" />
        <span className="core">◆</span>
      </div>
      <h2>Start a scan or pick one from the list</h2>
      <p className="muted">
        Upload a driver, installer or archive. Guardian recursively unpacks it, finds every kernel
        driver, and ranks them by evidence-backed BYOVD risk.
      </p>
      {stats && (
        <div className="tile-row landing-stats">
          <div className="tile"><span className="tile-value"><Counter value={stats.driver_candidates} /></span>
            <span className="tile-label">Drivers seen</span></div>
          <div className="tile"><span className="tile-value"><Counter value={stats.unique_blobs} /></span>
            <span className="tile-label">Unique blobs</span></div>
          <div className="tile"><span className="tile-value"><Counter value={stats.artifacts} /></span>
            <span className="tile-label">Artifacts</span></div>
          <div className="tile"><span className="tile-value">
            <Counter value={Object.values(stats.jobs || {}).reduce((s, n) => s + n, 0)} /></span>
            <span className="tile-label">Scans run</span></div>
        </div>
      )}
    </div>
  );
}

/* ---- app ---------------------------------------------------------- */

export default function App() {
  const [theme, toggleTheme] = useTheme();
  const [config, setConfig] = useState(null);
  const [stats, setStats] = useState(null);
  const [jobs, setJobs] = useState([]);
  const [view, setView] = useState("triage");
  const [jobId, setJobId] = useState(null);
  const [tab, setTab] = useState("drivers");
  const [job, setJob] = useState(null);
  const [events, setEvents] = useState([]);
  const [report, setReport] = useState(null);
  const [driverId, setDriverId] = useState(null);
  const [error, setError] = useState("");
  const lastEvent = useRef(0);

  const refreshJobs = useCallback(() => api.jobs().then(setJobs).catch((e) => setError(e.message)), []);

  useEffect(() => {
    api.config().then(setConfig).catch(() => {});
    api.dashboard().then(setStats).catch(() => {});
    refreshJobs();
  }, [refreshJobs]);

  // The URL hash is the source of truth for what is selected.
  useEffect(() => {
    const sync = () => {
      const h = readHash();
      setView(h.view);
      setJobId(h.job ?? null);
      setDriverId(h.driver ?? null);
      setTab(h.tab || "drivers");
    };
    sync();
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);
  const selectJob = (id) => writeHash(id, null, "drivers");
  const selectDriver = (id) => writeHash(jobId, id, tab);
  const selectTab = (next) => writeHash(jobId, driverId, next);

  // Keep the scan list live while anything is queued or running.
  const busy = jobs.some((j) => j.status === "running" || j.status === "queued");
  useEffect(() => {
    if (!busy) return undefined;
    const t = setInterval(refreshJobs, 3000);
    return () => clearInterval(t);
  }, [busy, refreshJobs]);

  // Poll the selected job until it finishes, then load its report.
  useEffect(() => {
    if (!jobId) return undefined;
    let cancelled = false;
    lastEvent.current = 0;
    setEvents([]);
    setReport(null);
    setJob(null);

    async function tick() {
      try {
        const j = await api.job(jobId);
        if (cancelled) return;
        setJob(j);
        const ev = await api.events(jobId, lastEvent.current);
        if (cancelled) return;
        if (ev.events.length) {
          lastEvent.current = ev.last_id;
          setEvents((prev) => [...prev, ...ev.events]);
        }
        if (j.status === "completed" || j.status === "failed") {
          if (j.status === "completed") setReport(await api.report(jobId));
          refreshJobs();
          api.dashboard().then(setStats).catch(() => {});
          return;
        }
        setTimeout(tick, 1000);
      } catch (e) {
        if (!cancelled) setError(e.message);
      }
    }
    tick();
    return () => {
      cancelled = true;
    };
  }, [jobId, refreshJobs]);

  const drivers = report?.driver_assessments || [];
  const selectedDriver = drivers.find((d) => d.artifact_id === driverId) || null;
  const showDrawer = view === "triage" && selectedDriver;

  return (
    <div className={showDrawer ? "layout with-drawer" : "layout"}>
      <nav className="sidebar">
        <div className="brand">
          <span className="logo" aria-hidden="true">◆</span>
          <div>
            <h1>Driver Guardian</h1>
            <p className="muted">Vulnerable-driver triage</p>
          </div>
          <button className="ghost theme-toggle" onClick={toggleTheme}
                  aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                  title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}>
            {theme === "dark" ? "☀" : "☾"}
          </button>
        </div>

        <div className="viewnav" role="tablist">
          <button className={view === "triage" ? "on" : ""}
                  onClick={() => writeHash(jobId, driverId, tab)}>Triage</button>
          <button className={view === "accuracy" ? "on" : ""}
                  onClick={() => { window.location.hash = "#/accuracy"; }}>Accuracy</button>
        </div>

        <h2 className="section-title">New scan</h2>
        <ScanForm ghidraAvailable={config?.ghidra_available} onStarted={(id) => { selectJob(id); refreshJobs(); }} />
        <h2 className="section-title">
          Scans <button className="link" onClick={refreshJobs}>refresh</button>
        </h2>
        <JobList jobs={jobs} selected={jobId} onSelect={selectJob} />
        {config && (
          <footer className="env">
            <span>
              <i className={`led ${config.ghidra_available ? "led-on" : "led-off"}`} aria-hidden="true" />
              Ghidra: {config.ghidra_available ? "available" : "not found"}
            </span>
            <span>
              <i className={`led ${config.llm_configured ? "led-on" : "led-off"}`} aria-hidden="true" />
              Verdict: {config.llm_configured ? `LLM (${config.llm_provider})` : "deterministic"}
            </span>
          </footer>
        )}
      </nav>

      <main className="main">
        {error && <p className="banner error" onClick={() => setError("")}>{error}</p>}

        {view === "accuracy" ? <Accuracy /> : (
          <>
            {!jobId && <Landing stats={stats} />}
            {job && (
              <>
                <header className="main-head">
                  <div>
                    <h2>{job.input_name}</h2>
                    <p className="muted">{job.input_path}</p>
                  </div>
                  {report && (
                    <a className="ghost-btn" href={`/api/jobs/${job.id}/report.md`} target="_blank" rel="noreferrer">
                      Markdown report
                    </a>
                  )}
                </header>
                {!report && job.status !== "failed" && <Progress job={job} events={events} />}
                {job.status === "failed" && (
                  <>
                    <p className="banner error">Scan failed: {job.error}</p>
                    <Progress job={job} events={events} />
                  </>
                )}
                {report && (
                  <>
                    <div className="tabs" role="tablist">
                      <button className={tab === "drivers" ? "on" : ""}
                              onClick={() => selectTab("drivers")}>
                        Drivers <span className="count">{drivers.length}</span>
                      </button>
                      <button className={tab === "metrics" ? "on" : ""}
                              onClick={() => selectTab("metrics")}>Metrics</button>
                    </div>
                    {tab === "metrics"
                      ? <Metrics report={report} />
                      : <DriverTable drivers={drivers} selected={driverId} onSelect={selectDriver} />}
                  </>
                )}
              </>
            )}
          </>
        )}
      </main>

      {showDrawer && <Drawer driver={selectedDriver} onClose={() => selectDriver(null)} />}
    </div>
  );
}
