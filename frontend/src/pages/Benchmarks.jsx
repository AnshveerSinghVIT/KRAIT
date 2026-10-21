import { useMemo, useState } from "react";
import { Gauge } from "lucide-react";
import { api } from "../api.js";
import { usePoll } from "../lib/hooks.js";
import { navigate } from "../lib/router.js";
import { dateTime, pct } from "../lib/format.js";
import { Donut } from "../components/charts.jsx";
import { Empty, Spinner, Stat, VerdictPill, Pill } from "../components/primitives.jsx";

const SETS = {
  strict: { label: "Strict", help: "Needs review counts as benign — what an automatic block rule would do." },
  lenient: { label: "Lenient", help: "Needs review counts as vulnerable — what a review queue would do." },
  decided: { label: "Decided only", help: "Needs-review drivers left out — accuracy of the calls KRAIT committed to." },
};

function Confusion({ m }) {
  return (
    <div className="confusion" role="table" aria-label="Confusion matrix">
      <span />
      <span className="cm-h">Flagged</span>
      <span className="cm-h">Not flagged</span>
      <span className="cm-r">Actually vulnerable</span>
      <span className="cm good">{m.tp}<small>caught</small></span>
      <span className={`cm ${m.fn ? "bad" : "zero"}`}>{m.fn}<small>missed</small></span>
      <span className="cm-r">Actually benign</span>
      <span className={`cm ${m.fp ? "bad" : "zero"}`}>{m.fp}<small>false alarm</small></span>
      <span className="cm good">{m.tn}<small>cleared</small></span>
    </div>
  );
}

function Run({ id }) {
  const [set, setSet] = useState("strict");
  const { data: run, loading, error } = usePoll((o) => api.benchmark(id, o), { deps: [id] });
  const verdicts = useMemo(() => {
    const c = { vulnerable: 0, inconclusive: 0, not_vulnerable: 0 };
    for (const i of run?.items || []) if (i.verdict in c) c[i.verdict] += 1;
    return c;
  }, [run]);

  if (loading && !run) return <Spinner label="Loading run…" />;
  if (error && !run) return <p className="form-error">{error.message}</p>;
  if (!run) return null;
  const m = run[set] || {};

  return (
    <>
      <div className="seg" role="tablist">
        {Object.entries(SETS).map(([k, s]) => (
          <button key={k} role="tab" aria-selected={set === k} className={set === k ? "on" : ""}
            onClick={() => setSet(k)}>{s.label}</button>
        ))}
      </div>
      <p className="muted sm seg-help">{SETS[set].help}</p>

      <div className="stat-grid">
        <Stat value={pct(m.precision)} label="Precision" hint="Flagged drivers that really were vulnerable" />
        <Stat value={pct(m.recall)} label="Recall" hint="Vulnerable drivers that were caught" />
        <Stat value={pct(m.accuracy)} label="Accuracy" />
        <Stat value={pct(run.abstention_rate)} label="Needs review" hint={`${run.inconclusive} of ${run.labelled} drivers`}
          tone={run.abstention_rate > 0.5 ? "warn" : undefined} />
      </div>

      <div className="two-col">
        <section className="card">
          <h3 className="card-h">Outcome</h3>
          <Confusion m={m} />
        </section>
        <section className="card">
          <h3 className="card-h">Verdicts</h3>
          <Donut centerLabel={run.labelled} centerSub="drivers" segments={[
            { label: "Vulnerable", value: verdicts.vulnerable, tone: "crit" },
            { label: "Needs review", value: verdicts.inconclusive, tone: "warn" },
            { label: "No issue", value: verdicts.not_vulnerable, tone: "ok" },
          ]} />
        </section>
      </div>

      <section className="card">
        <h3 className="card-h">Per driver <span className="count">{run.items?.length}</span></h3>
        <div className="bench-table">
          <div className="bt-head"><span>Driver</span><span>Truth</span><span>Verdict</span><span className="hide-sm">Source</span></div>
          {(run.items || []).map((i) => {
            const wrong = (i.label === "vulnerable" && i.verdict === "not_vulnerable")
              || (i.label === "benign" && i.verdict === "vulnerable");
            return (
              <div key={i.sha256 || i.name} className={`bt-row${wrong ? " wrong" : ""}`}>
                <span className="mono-name" title={i.sha256}>{i.name}</span>
                <span><Pill tone={i.label === "vulnerable" ? "crit" : "muted"}>{i.label || "—"}</Pill></span>
                <span><VerdictPill verdict={i.verdict} /></span>
                <span className="hide-sm muted">{i.source === "llm" ? "AI" : "Rule-based"}</span>
              </div>
            );
          })}
        </div>
      </section>
    </>
  );
}

export default function Benchmarks({ benchmarkId }) {
  const { data: runs, loading } = usePoll((o) => api.benchmarks(o));
  const current = benchmarkId || runs?.[0]?.id;

  return (
    <div className="page">
      <header className="page-head">
        <h1>Accuracy</h1>
        <p className="lede">How KRAIT scores against labelled drivers. Runs are created with <code>guardian benchmark</code>.</p>
      </header>
      {loading && !runs && <Spinner label="Loading…" />}
      {runs && runs.length === 0 && (
        <Empty icon={Gauge} title="No benchmark runs yet">
          Run <code>guardian benchmark &lt;corpus&gt; --labels labels.csv --mode deep</code>, then refresh.
        </Empty>
      )}
      {runs && runs.length > 0 && (
        <>
          <label className="run-select">
            <span className="field-label">Run</span>
            <select value={current} onChange={(e) => navigate({ page: "benchmarks", benchmark: e.target.value })}>
              {runs.map((r) => (
                <option key={r.id} value={r.id}>{r.run} · {r.labelled} drivers · {dateTime(r.modified)}</option>
              ))}
            </select>
          </label>
          {current && <Run id={current} />}
        </>
      )}
    </div>
  );
}
