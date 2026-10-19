import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api.js";

const VERDICT_LABEL = {
  vulnerable: "Vulnerable",
  not_vulnerable: "Not vulnerable",
  inconclusive: "Inconclusive",
};

function fmtTime(seconds) {
  if (!seconds) return "";
  return new Date(seconds * 1000).toLocaleString();
}

function Badge({ kind, children }) {
  return <span className={`badge badge-${kind}`}>{children}</span>;
}

/* ---- sidebar ------------------------------------------------------ */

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
      e.target.reset();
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
        <label className="field">
          <span>Driver, package or archive</span>
          <input type="file" onChange={(e) => setFile(e.target.files[0] || null)} />
        </label>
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

      <button className="primary" disabled={!ready || busy}>
        {busy ? "Starting…" : "Start scan"}
      </button>
      {error && <p className="hint error">{error}</p>}
    </form>
  );
}

function JobList({ jobs, selected, onSelect }) {
  if (!jobs.length) return <p className="empty">No scans yet.</p>;
  return (
    <ul className="job-list">
      {jobs.map((j) => (
        <li key={j.id}>
          <button className={j.id === selected ? "job on" : "job"} onClick={() => onSelect(j.id)}>
            <span className="job-name" title={j.input_path}>{j.input_name}</span>
            <span className="job-meta">
              <Badge kind={j.status}>{j.status}</Badge>
              <span>{j.mode}</span>
              <span>{fmtTime(j.created)}</span>
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

/* ---- main pane ---------------------------------------------------- */

function Progress({ job, events }) {
  return (
    <div className="progress">
      <div className="progress-head">
        <Badge kind={job.status}>{job.status}</Badge>
        <span>Stage: {job.stage}</span>
      </div>
      <ol className="event-log">
        {events.slice(-12).map((e) => (
          <li key={e.id} className={`ev-${e.level}`}>
            {e.message}
          </li>
        ))}
      </ol>
    </div>
  );
}

function Summary({ report }) {
  const s = report.summary;
  const stats = [
    ["Artifacts", s.artifacts],
    ["Unique blobs", s.unique_content],
    ["Analyzed", s.static_analysis.unique_targets],
    ["Findings", s.finding_count],
  ];
  return (
    <div className="summary">
      {stats.map(([label, value]) => (
        <div key={label} className="stat">
          <span className="stat-value">{value}</span>
          <span className="stat-label">{label}</span>
        </div>
      ))}
      <div className="stat verdicts">
        {Object.entries(s.verdicts || {}).map(([v, n]) => (
          <span key={v} className={`chip verdict-${v}`}>
            {VERDICT_LABEL[v] || v}: {n}
          </span>
        ))}
      </div>
    </div>
  );
}

function DriverTable({ drivers, selected, onSelect }) {
  if (!drivers.length) return <p className="empty">No kernel drivers were found in this input.</p>;
  return (
    <table className="drivers">
      <thead>
        <tr>
          <th>Driver</th>
          <th>Verdict</th>
          <th>Risk</th>
          <th className="num">Score</th>
          <th className="num">Findings</th>
        </tr>
      </thead>
      <tbody>
        {drivers.map((d) => {
          const a = d.assessment || {};
          const v = d.verdict || {};
          return (
            <tr
              key={d.artifact_id}
              className={d.artifact_id === selected ? "on" : ""}
              onClick={() => onSelect(d.artifact_id)}
            >
              <td className="name" title={d.sha256}>{d.name}</td>
              <td>
                <span className={`chip verdict-${v.verdict}`}>{VERDICT_LABEL[v.verdict] || "—"}</span>
              </td>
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
  );
}

/* ---- drawer ------------------------------------------------------- */

function Drawer({ driver, onClose }) {
  if (!driver) return null;
  const a = driver.assessment || {};
  const v = driver.verdict || {};
  const cited = new Set(v.cited_evidence_ids || []);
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
          <strong>{VERDICT_LABEL[v.verdict] || "No verdict"}</strong>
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
            <p className="muted">{f.rationale}</p>
            <ul className="evidence">
              {f.evidence.map((e) => (
                <li key={e.id} className={cited.has(e.id) ? "cited" : ""}>
                  <code>{e.id}</code>
                  <span className="ev-kind">{e.kind}</span>
                  <span>{e.detail}</span>
                  {e.location && <span className="muted"> @ {e.location}</span>}
                </li>
              ))}
            </ul>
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

/* ---- app ---------------------------------------------------------- */

export default function App() {
  const [config, setConfig] = useState(null);
  const [jobs, setJobs] = useState([]);
  const [jobId, setJobId] = useState(null);
  const [job, setJob] = useState(null);
  const [events, setEvents] = useState([]);
  const [report, setReport] = useState(null);
  const [driverId, setDriverId] = useState(null);
  const [error, setError] = useState("");
  const lastEvent = useRef(0);

  const refreshJobs = useCallback(() => api.jobs().then(setJobs).catch((e) => setError(e.message)), []);

  useEffect(() => {
    api.config().then(setConfig).catch(() => {});
    refreshJobs();
  }, [refreshJobs]);

  // Poll the selected job until it finishes, then load its report.
  useEffect(() => {
    if (!jobId) return undefined;
    let cancelled = false;
    lastEvent.current = 0;
    setEvents([]);
    setReport(null);
    setDriverId(null);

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

  return (
    <div className={selectedDriver ? "layout with-drawer" : "layout"}>
      <nav className="sidebar">
        <div className="brand">
          <span className="logo" aria-hidden="true">◆</span>
          <div>
            <h1>Driver Guardian</h1>
            <p className="muted">Vulnerable-driver triage</p>
          </div>
        </div>
        <h2 className="section-title">New scan</h2>
        <ScanForm ghidraAvailable={config?.ghidra_available} onStarted={(id) => { setJobId(id); refreshJobs(); }} />
        <h2 className="section-title">
          Scans <button className="link" onClick={refreshJobs}>refresh</button>
        </h2>
        <JobList jobs={jobs} selected={jobId} onSelect={setJobId} />
        {config && (
          <footer className="env">
            <span>Ghidra: {config.ghidra_available ? "available" : "not found"}</span>
            <span>
              Verdict: {config.llm_configured ? `LLM (${config.llm_provider})` : "deterministic"}
            </span>
          </footer>
        )}
      </nav>

      <main className="main">
        {error && <p className="banner error" onClick={() => setError("")}>{error}</p>}
        {!jobId && (
          <div className="placeholder">
            <h2>Start a scan or pick one from the list</h2>
            <p className="muted">
              Upload a driver, installer or archive. Guardian recursively unpacks it, finds every kernel
              driver, and ranks them by evidence-backed BYOVD risk.
            </p>
          </div>
        )}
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
            {!report && <Progress job={job} events={events} />}
            {job.status === "failed" && <p className="banner error">Scan failed: {job.error}</p>}
            {report && (
              <>
                <Summary report={report} />
                <DriverTable drivers={drivers} selected={driverId} onSelect={setDriverId} />
              </>
            )}
          </>
        )}
      </main>

      <Drawer driver={selectedDriver} onClose={() => setDriverId(null)} />
    </div>
  );
}
