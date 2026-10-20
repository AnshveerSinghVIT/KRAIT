/* Accuracy view: the benchmark results, read from work/benchmarks.

   The benchmark is run from the CLI against a labelled corpus; this view only
   displays what it wrote. It shows all three counting modes side by side on
   purpose. "Inconclusive" is an abstention, not an answer, so a single
   accuracy figure would be a choice disguised as a fact:

     strict   inconclusive counted as benign   (an automated blocking gate)
     lenient  inconclusive counted as vulnerable (a review queue)
     decided  inconclusive excluded            (accuracy of committed calls)

   The confusion matrix is shown for the mode you pick, because precision and
   recall without the counts behind them hide how small the corpus is. */
import { useEffect, useMemo, useState } from "react";
import { api } from "./api.js";
import { Counter, DataTable, Meter, VERDICT_LABEL } from "./charts.jsx";

const MODES = [
  ["strict", "Strict", "inconclusive = benign · what a blocking gate would do"],
  ["lenient", "Lenient", "inconclusive = vulnerable · what a review queue would do"],
  ["decided", "Decided only", "inconclusive excluded · accuracy of committed calls"],
];

const pct = (v) => (v == null ? "—" : `${(v * 100).toFixed(1)}%`);

function MetricCell({ label, value, hint }) {
  return (
    <div className="acc-metric" title={hint || undefined}>
      <span className="acc-metric-value">
        {value == null ? "—" : <Counter value={value * 100} decimals={1} suffix="%" />}
      </span>
      <span className="acc-metric-label">{label}</span>
    </div>
  );
}

/** The 2x2 the metrics are computed from. Shown because a recall of 1.00 over
 *  one positive is a very different claim from 1.00 over thirty. */
function Confusion({ m }) {
  if (!m) return null;
  // An empty cell is tinted neutral rather than green: a true-positive count
  // of zero is not a good outcome, and colouring it green would say it was.
  const cell = (n, kind, title) => (
    <td className={`cm cm-${n ? kind : "zero"}`} title={title}><strong>{n ?? 0}</strong></td>
  );
  return (
    <table className="confusion">
      <caption>Confusion matrix</caption>
      <thead>
        <tr><th /><th>Predicted vulnerable</th><th>Predicted benign</th></tr>
      </thead>
      <tbody>
        <tr>
          <th>Actually vulnerable</th>
          {cell(m.tp, "good", "True positives: correctly flagged")}
          {cell(m.fn, "bad", "False negatives: missed vulnerable drivers")}
        </tr>
        <tr>
          <th>Actually benign</th>
          {cell(m.fp, "bad", "False positives: benign drivers flagged")}
          {cell(m.tn, "good", "True negatives: correctly cleared")}
        </tr>
      </tbody>
    </table>
  );
}

export default function Accuracy() {
  const [runs, setRuns] = useState(null);
  const [selected, setSelected] = useState(null);
  const [detail, setDetail] = useState(null);
  const [mode, setMode] = useState("strict");
  const [error, setError] = useState("");

  useEffect(() => {
    api.benchmarks()
      .then((rows) => {
        setRuns(rows);
        if (rows.length) setSelected(rows[0].id);
      })
      .catch((e) => setError(e.message));
  }, []);

  useEffect(() => {
    if (!selected) return;
    setDetail(null);
    api.benchmark(selected).then(setDetail).catch((e) => setError(e.message));
  }, [selected]);

  const m = detail?.[mode];
  const wrong = useMemo(
    () => (detail?.items || []).filter(
      (i) => (i.label === "vulnerable" && i.verdict === "not_vulnerable")
        || (i.label === "benign" && i.verdict === "vulnerable")),
    [detail]);

  if (error) return <p className="banner error">{error}</p>;
  if (runs === null) return <div className="skeleton-block" aria-busy="true" />;

  if (!runs.length) {
    return (
      <div className="placeholder">
        <h2>No benchmark runs yet</h2>
        <p className="muted">
          Accuracy is measured against a labelled corpus, not against a scan. Build the corpus
          and run the benchmark, then this view fills in:
        </p>
        <pre className="cmd">python benchmarks/fetch_corpus.py{"\n"}
guardian benchmark benchmarks/corpus --labels benchmarks/labels.local.csv --mode deep</pre>
      </div>
    );
  }

  return (
    <section className="accuracy" aria-label="Accuracy benchmark">
      <div className="acc-head">
        <label className="field inline">
          <span>Benchmark run</span>
          <select value={selected || ""} onChange={(e) => setSelected(e.target.value)}>
            {runs.map((r) => (
              <option key={r.id} value={r.id}>
                {r.run !== "benchmarks" ? `${r.run} · ` : ""}
                {r.labelled} drivers · {new Date(r.modified * 1000).toLocaleString()}
              </option>
            ))}
          </select>
        </label>
        <div className="segmented" role="tablist">
          {MODES.map(([key, label, hint]) => (
            <button key={key} type="button" title={hint}
                    className={mode === key ? "on" : ""} onClick={() => setMode(key)}>
              {label}
            </button>
          ))}
        </div>
      </div>

      {!detail ? <div className="skeleton-block" aria-busy="true" /> : (
        <>
          <p className="card-note acc-mode-note">{MODES.find(([k]) => k === mode)[2]}</p>

          <div className="metric-grid">
            <article className="card">
              <header className="card-head"><h3>Scores</h3></header>
              <div className="acc-metrics">
                <MetricCell label="Precision" value={m?.precision}
                            hint="Of the drivers called vulnerable, how many were." />
                <MetricCell label="Recall" value={m?.recall}
                            hint="Of the vulnerable drivers, how many were caught." />
                <MetricCell label="F1" value={m?.f1} />
                <MetricCell label="Accuracy" value={m?.accuracy} />
              </div>
              <Meter
                label="Abstention rate"
                value={detail.inconclusive || 0}
                of={detail.labelled || 0}
                hint="Drivers left inconclusive. Read every score above next to this number:
                      abstaining often makes precision look better than the tool is."
              />
            </article>

            <article className="card">
              <header className="card-head"><h3>Counts</h3></header>
              <Confusion m={m} />
              <p className="card-foot">
                {detail.labelled} labelled drivers
                {detail.unlabelled ? ` (${detail.unlabelled} unlabelled, skipped)` : ""}.
                {wrong.length === 0
                  ? " No driver was misclassified in a committed call."
                  : ` ${wrong.length} misclassified.`}
              </p>
            </article>
          </div>

          {wrong.length > 0 && (
            <article className="card card-wide">
              <header className="card-head"><h3>Misclassified</h3></header>
              <DataTable
                caption="Drivers where a committed call was wrong"
                head={["Driver", "Label", "Verdict", "Source", "Risk"]}
                rows={wrong.map((i) => [i.name, i.label,
                                        VERDICT_LABEL[i.verdict] || i.verdict || "—",
                                        i.source || "—",
                                        `${i.risk_band || "—"} (${i.risk_score ?? "—"})`])}
              />
            </article>
          )}

          <article className="card card-wide">
            <header className="card-head">
              <h3>Per-driver results</h3>
              <span className="card-note">{detail.items?.length || 0} drivers</span>
            </header>
            <div className="table-wrap">
              <table className="drivers acc-table">
                <thead>
                  <tr>
                    <th>Driver</th><th>Label</th><th>Verdict</th><th>Source</th>
                    <th>Risk</th><th className="num">Score</th>
                  </tr>
                </thead>
                <tbody>
                  {[...(detail.items || [])]
                    .sort((a, b) => (a.label || "").localeCompare(b.label || "")
                      || (a.name || "").localeCompare(b.name || ""))
                    .map((i) => {
                      const bad = wrong.includes(i);
                      return (
                        <tr key={i.sha256 || i.name} className={bad ? "row-wrong" : ""}>
                          <td className="name" title={i.sha256}>
                            {bad && <span className="warn-mark" title="misclassified">⚠</span>}
                            {i.name}
                          </td>
                          <td><span className={`chip label-${i.label}`}>{i.label || "—"}</span></td>
                          <td>
                            <span className={`chip verdict-${i.verdict}`}>
                              {VERDICT_LABEL[i.verdict] || i.verdict || "—"}
                            </span>
                          </td>
                          <td className="muted">{i.source || "—"}</td>
                          <td>{i.risk_band || "—"}</td>
                          <td className="num">{i.risk_score ?? "—"}</td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          </article>

          <p className="table-note">
            Precision {pct(m?.precision)} / recall {pct(m?.recall)} on this corpus. These numbers
            describe <em>this</em> corpus only: they depend on its families, its size and on the
            labels being right.
          </p>
        </>
      )}
    </section>
  );
}
