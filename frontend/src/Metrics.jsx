/* The metrics panel for one scan.
   Everything here is derived from the report the backend already returns, so a
   number on screen always corresponds to drivers in the table below it. The
   panel answers four questions, in order: what did the scan decide, how sure
   is it, what evidence did it have, and which capabilities turned up. */
import { useMemo, useState } from "react";
import {
  CategoryBars, Counter, DataTable, Meter, StatRow, StatTile, TierLadder, VerdictBar,
  TIER_LABEL, TIER_ORDER, VERDICT_LABEL, VERDICT_ORDER, categoryLabel,
} from "./charts.jsx";

const EVIDENCE_LABEL = {
  import: "Imports",
  string: "Strings",
  yara: "YARA",
  ghidra: "Code paths",
};

/** Cross-tabulate findings by capability and tier.
 *  Done here rather than server-side because the report already carries every
 *  finding, and this keeps the shape the chart wants next to the chart. */
function categoryRows(drivers) {
  const by = new Map();
  for (const d of drivers) {
    for (const f of (d.assessment?.findings || [])) {
      const row = by.get(f.category) || { category: f.category, total: 0, tiers: {} };
      row.total += 1;
      row.tiers[f.tier] = (row.tiers[f.tier] || 0) + 1;
      by.set(f.category, row);
    }
  }
  return [...by.values()];
}

export default function Metrics({ report }) {
  const [tables, setTables] = useState(false);
  const summary = report.summary || {};
  const m = summary.metrics || {};
  const verdicts = summary.verdicts || {};
  const drivers = report.driver_assessments || [];
  const rows = useMemo(() => categoryRows(drivers), [drivers]);

  const deep = Boolean(report.job?.stats?.analysis?.deep);
  const evidence = m.evidence_by_kind || {};
  const total = m.drivers || 0;
  const seconds = m.analysis_seconds || {};

  return (
    <section className="metrics" aria-label="Scan metrics">
      <StatRow>
        <StatTile label="Drivers analysed" value={total} delay={0} />
        <StatTile label="Vulnerable" value={verdicts.vulnerable || 0} tone="critical" delay={60}
                  hint="Committed calls, each citing evidence" />
        <StatTile label="Need review" value={verdicts.inconclusive || 0} tone="warning" delay={120}
                  hint="Abstentions: evidence did not settle it" />
        <StatTile label="Findings" value={summary.finding_count || 0} delay={180} />
        <StatTile label="Top risk score" value={m.risk_score?.max} delay={240} />
        <StatTile label="Analysis time" value={seconds.total} decimals={1} suffix="s" delay={300}
                  hint={seconds.slowest ? `slowest driver ${seconds.slowest}s` : undefined} />
      </StatRow>

      <div className="metric-grid">
        <article className="card">
          <header className="card-head">
            <h3>Verdict distribution</h3>
            <span className="card-note">{deep ? "deep scan" : "fast scan"}</span>
          </header>
          <VerdictBar counts={verdicts} total={total} />
          <Meter
            label="Decisiveness"
            value={m.decided || 0}
            of={total}
            hint="Share of drivers the tool committed on instead of abstaining. A tool that
                  abstains on everything has perfect precision and no value, so this is the
                  number to read next to any accuracy figure."
          />
        </article>

        <article className="card">
          <header className="card-head">
            <h3>Evidence behind the verdicts</h3>
          </header>
          <div className="mini-tiles">
            {["import", "string", "yara", "ghidra"].map((k) => (
              <div key={k} className="mini">
                <span className="mini-value"><Counter value={evidence[k] || 0} /></span>
                <span className="mini-label">{EVIDENCE_LABEL[k]}</span>
              </div>
            ))}
          </div>
          <Meter label="Exposed to user mode" value={m.exposed_interface || 0} of={total}
                 hint="Driver creates a device object or symbolic link a caller can open." />
          <Meter label="With code-path evidence" value={m.with_path_evidence || 0} of={total}
                 hint={deep
                   ? "Ghidra recovered a dispatch handler and traced it to a dangerous API."
                   : "Fast scan: no code-path evidence is collected. Run a deep scan to raise findings above 'exposed'."} />
        </article>

        <article className="card card-wide">
          <header className="card-head">
            <h3>Confidence ladder</h3>
            <span className="card-note">findings by tier</span>
          </header>
          <TierLadder byTier={m.findings_by_tier || {}} />
          <p className="card-foot">
            A finding only climbs a rung with stronger evidence. Static analysis stops at
            <strong> exposed</strong>; <strong>reachable</strong> and <strong>unprotected</strong>
            {" "}need code-path evidence from a deep scan.
          </p>
        </article>

        <article className="card card-wide">
          <header className="card-head">
            <h3>Capabilities found</h3>
            <span className="card-note">stacked by tier</span>
          </header>
          <CategoryBars rows={rows} />
        </article>
      </div>

      <button className="link" onClick={() => setTables((v) => !v)}>
        {tables ? "Hide data tables" : "Show data tables"}
      </button>
      {tables && (
        <div className="tables">
          <DataTable
            caption="Verdicts"
            head={["Verdict", "Drivers"]}
            rows={VERDICT_ORDER.map((k) => [VERDICT_LABEL[k], verdicts[k] || 0])}
          />
          <DataTable
            caption="Findings by tier"
            head={["Tier", "Findings"]}
            rows={TIER_ORDER.map((t) => [TIER_LABEL[t], (m.findings_by_tier || {})[t] || 0])}
          />
          <DataTable
            caption="Findings by capability"
            head={["Capability", "Findings"]}
            rows={[...rows].sort((a, b) => b.total - a.total)
              .map((r) => [categoryLabel(r.category), r.total])}
          />
        </div>
      )}
    </section>
  );
}
