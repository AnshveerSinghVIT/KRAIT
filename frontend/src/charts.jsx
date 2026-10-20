/* Chart primitives for the metrics panel.
   Deliberately dependency-free: these are CSS-grid/flex bars rather than an
   SVG charting library, so they reflow at any width and inherit the theme
   tokens (including dark mode) without a second colour system.

   Colour follows the job of the data, not decoration:
     - verdicts are a *status* encoding (fixed red/amber/green), and a status
       colour never carries meaning alone — every segment and legend entry
       ships an icon and a text label;
     - tiers are an *ordinal* escalation ladder, so they use one hue stepped
       light→dark (--tier-1..5), validated for both surfaces;
     - counts per capability reuse that same tier ramp, so a colour means the
       same thing in every chart on the page.
   Every mark has a hover tooltip, and each chart can be read as a table. */
import { useEffect, useRef, useState } from "react";

export const TIER_ORDER = ["observed", "exposed", "reachable", "unprotected", "known_vulnerable"];
export const TIER_LABEL = {
  observed: "Observed",
  exposed: "Exposed",
  reachable: "Reachable",
  unprotected: "Unprotected",
  known_vulnerable: "Known vulnerable",
};
// What each rung actually means, shown on hover — the ladder is the core idea
// of the tool and the UI should not make you read the README to follow it.
export const TIER_HELP = {
  observed: "Capability present in the binary (imports only).",
  exposed: "…and the driver has a user-mode interface.",
  reachable: "…and code reaches it from a dispatch handler, with a check on the path.",
  unprotected: "…reachable with no access check found on the path.",
  known_vulnerable: "An analyst-reviewed rule identifies this driver.",
};
export const VERDICT_ORDER = ["vulnerable", "inconclusive", "not_vulnerable"];
export const VERDICT_LABEL = {
  vulnerable: "Vulnerable",
  inconclusive: "Inconclusive",
  not_vulnerable: "Not vulnerable",
};
// Icon + label is the mitigation for status colour: the amber and red steps sit
// below 3:1 on a light surface, so hue is never the only cue.
export const VERDICT_ICON = { vulnerable: "▲", inconclusive: "◆", not_vulnerable: "●" };

const EASE_MS = 650;

export function prefersReducedMotion() {
  return typeof window !== "undefined"
    && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}

/* ---- animated counter -------------------------------------------------- */

/** Count up to `value`, or jump straight to it when motion is reduced. */
export function useCountUp(value, { duration = EASE_MS } = {}) {
  const target = Number.isFinite(value) ? value : 0;
  const [shown, setShown] = useState(() => (prefersReducedMotion() ? target : 0));
  const from = useRef(target);

  useEffect(() => {
    if (prefersReducedMotion()) {
      setShown(target);
      return undefined;
    }
    const start = performance.now();
    const origin = from.current;
    let raf = 0;
    const step = (now) => {
      const t = Math.min(1, (now - start) / duration);
      // easeOutCubic: fast first, settles without overshoot.
      const eased = 1 - (1 - t) ** 3;
      setShown(origin + (target - origin) * eased);
      if (t < 1) raf = requestAnimationFrame(step);
      else from.current = target;
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target, duration]);

  return shown;
}

/** A number that animates when it changes. `decimals` keeps percentages calm. */
export function Counter({ value, decimals = 0, suffix = "" }) {
  const shown = useCountUp(value);
  if (value == null) return <>—</>;
  return <>{shown.toFixed(decimals)}{suffix}</>;
}

/* ---- tooltip ----------------------------------------------------------- */

/** Hover layer shared by the bars: one absolutely positioned box per chart. */
function useTooltip() {
  const [tip, setTip] = useState(null);
  const show = (text) => (e) => {
    const box = e.currentTarget.closest(".chart")?.getBoundingClientRect();
    if (!box) return;
    setTip({ text, x: e.clientX - box.left, y: e.clientY - box.top });
  };
  return [tip, show, () => setTip(null)];
}

function Tip({ tip }) {
  if (!tip) return null;
  return (
    <div className="viz-tip" style={{ left: tip.x, top: tip.y }} role="status">
      {tip.text}
    </div>
  );
}

/* ---- stat tiles -------------------------------------------------------- */

/** A headline number. No plot, so no tooltip — the label carries the meaning. */
export function StatTile({ label, value, decimals = 0, suffix = "", hint, tone, delay = 0 }) {
  return (
    <div
      className={`tile${tone ? ` tile-${tone}` : ""}`}
      style={{ "--delay": `${delay}ms` }}
      title={hint || undefined}
    >
      <span className="tile-value">
        {value == null ? "—" : <Counter value={value} decimals={decimals} suffix={suffix} />}
      </span>
      <span className="tile-label">{label}</span>
      {hint && <span className="tile-hint">{hint}</span>}
    </div>
  );
}

export function StatRow({ children }) {
  return <div className="tile-row">{children}</div>;
}

/* ---- verdict distribution --------------------------------------------- */

/** One stacked bar of the three verdicts, with an icon+label legend.
 *  Segments are separated by a 2px surface gap so adjacent fills never touch. */
export function VerdictBar({ counts, total }) {
  const [tip, show, hide] = useTooltip();
  const n = total || VERDICT_ORDER.reduce((s, k) => s + (counts[k] || 0), 0);
  const present = VERDICT_ORDER.filter((k) => counts[k]);
  if (!n) return <p className="empty">No drivers to summarise.</p>;

  return (
    <div className="chart">
      <div className="stackbar" role="img"
           aria-label={present.map((k) => `${VERDICT_LABEL[k]}: ${counts[k]}`).join(", ")}>
        {present.map((k) => {
          const pct = (counts[k] / n) * 100;
          const text = `${VERDICT_LABEL[k]}: ${counts[k]} of ${n} (${pct.toFixed(0)}%)`;
          return (
            <div
              key={k}
              className={`seg seg-${k}`}
              style={{ "--pct": `${pct}%` }}
              onMouseMove={show(text)}
              onMouseLeave={hide}
              title={text}
            >
              {/* Direct label, shown only when the segment is wide enough to hold it. */}
              {pct >= 12 && <span className="seg-label">{counts[k]}</span>}
            </div>
          );
        })}
      </div>
      <ul className="legend">
        {VERDICT_ORDER.map((k) => (
          <li key={k} className={counts[k] ? "" : "legend-zero"}>
            <span className={`dot dot-${k}`} aria-hidden="true">{VERDICT_ICON[k]}</span>
            {VERDICT_LABEL[k]}
            <strong>{counts[k] || 0}</strong>
          </li>
        ))}
      </ul>
      <Tip tip={tip} />
    </div>
  );
}

/* ---- tier ladder ------------------------------------------------------- */

/** Findings per confidence tier, drawn as the escalation ladder it is:
 *  bottom rung first, one hue deepening as the evidence gets stronger. */
export function TierLadder({ byTier }) {
  const [tip, show, hide] = useTooltip();
  const rows = TIER_ORDER.map((tier, i) => ({
    tier, n: byTier[tier] || 0, step: i + 1,
  }));
  const max = Math.max(1, ...rows.map((r) => r.n));
  const total = rows.reduce((s, r) => s + r.n, 0);
  if (!total) return <p className="empty">No catalogued capabilities in this scan.</p>;

  return (
    <div className="chart">
      <ul className="hbars">
        {rows.map((r, i) => {
          const text = `${TIER_LABEL[r.tier]}: ${r.n} finding${r.n === 1 ? "" : "s"} — ${TIER_HELP[r.tier]}`;
          return (
            <li key={r.tier} style={{ "--delay": `${i * 60}ms` }}>
              <span className="hbar-label" title={TIER_HELP[r.tier]}>{TIER_LABEL[r.tier]}</span>
              <span className="hbar-track">
                {/* A zero count draws no mark at all: a minimum-width sliver
                    would read as "a little" rather than "none". */}
                {r.n > 0 && (
                  <span
                    className="hbar-fill"
                    data-tier={r.step}
                    style={{ "--pct": `${(r.n / max) * 100}%` }}
                    onMouseMove={show(text)}
                    onMouseLeave={hide}
                    title={text}
                  />
                )}
              </span>
              <span className="hbar-value">{r.n}</span>
            </li>
          );
        })}
      </ul>
      <Tip tip={tip} />
    </div>
  );
}

/* ---- capabilities by tier --------------------------------------------- */

const CATEGORY_LABEL = {
  physical_memory: "Physical memory",
  arbitrary_memory_rw: "Arbitrary memory R/W",
  model_specific_registers: "MSR access",
  io_port_access: "I/O port access",
  process_control: "Process control",
  process_access: "Process lookup",
  callback_tampering: "Callback tampering",
  module_loading: "Module loading",
  registry_access: "Registry access",
  file_access: "File access",
  firmware_access: "Firmware access",
  pci_config: "PCI config",
};

export function categoryLabel(id) {
  return CATEGORY_LABEL[id] || (id || "").replace(/_/g, " ");
}

/** Which capabilities showed up, and how far up the ladder each one got.
 *  Stacked by tier using the same ramp as the ladder above, so a shade means
 *  one thing across the whole panel. Top 8 shown; the rest fold into "Other". */
export function CategoryBars({ rows, limit = 8 }) {
  const [tip, show, hide] = useTooltip();
  if (!rows.length) return <p className="empty">No catalogued capabilities in this scan.</p>;

  const sorted = [...rows].sort((a, b) => b.total - a.total);
  const head = sorted.slice(0, limit);
  const tail = sorted.slice(limit);
  if (tail.length) {
    const other = { category: "__other", total: 0, tiers: {} };
    for (const r of tail) {
      other.total += r.total;
      for (const [t, n] of Object.entries(r.tiers)) other.tiers[t] = (other.tiers[t] || 0) + n;
    }
    head.push(other);
  }
  const max = Math.max(1, ...head.map((r) => r.total));

  return (
    <div className="chart">
      <ul className="hbars hbars-wide">
        {head.map((r, i) => (
          <li key={r.category} style={{ "--delay": `${i * 55}ms` }}>
            <span className="hbar-label">
              {r.category === "__other" ? `Other (${tail.length})` : categoryLabel(r.category)}
            </span>
            <span className="hbar-track">
              <span className="hbar-stack" style={{ "--pct": `${(r.total / max) * 100}%` }}>
                {TIER_ORDER.map((tier, ti) => {
                  const n = r.tiers[tier] || 0;
                  if (!n) return null;
                  const label = r.category === "__other" ? "Other" : categoryLabel(r.category);
                  const text = `${label} — ${TIER_LABEL[tier]}: ${n}`;
                  return (
                    <span
                      key={tier}
                      className="stack-seg"
                      data-tier={ti + 1}
                      style={{ "--share": `${(n / r.total) * 100}%` }}
                      onMouseMove={show(text)}
                      onMouseLeave={hide}
                      title={text}
                    />
                  );
                })}
              </span>
            </span>
            <span className="hbar-value">{r.total}</span>
          </li>
        ))}
      </ul>
      <ul className="legend legend-tiers">
        {TIER_ORDER.map((tier, i) => (
          <li key={tier}>
            <span className="swatch" data-tier={i + 1} aria-hidden="true" />
            {TIER_LABEL[tier]}
          </li>
        ))}
      </ul>
      <Tip tip={tip} />
    </div>
  );
}

/* ---- meter ------------------------------------------------------------- */

/** A share of a whole (coverage, decisiveness). Labelled with both numbers,
 *  because a bare percentage hides how small the denominator can be. */
export function Meter({ label, value, of, hint }) {
  const pct = of ? (value / of) * 100 : 0;
  return (
    <div className="meter" title={hint || undefined}>
      <div className="meter-head">
        <span>{label}</span>
        <span className="meter-num">
          <Counter value={value} />/{of} · <Counter value={pct} decimals={0} suffix="%" />
        </span>
      </div>
      <span className="meter-track">
        <span className="meter-fill" style={{ "--pct": `${pct}%` }} />
      </span>
      {hint && <p className="meter-hint">{hint}</p>}
    </div>
  );
}

/* ---- table view -------------------------------------------------------- */

/** The accessible fallback for every chart above: the same numbers as text. */
export function DataTable({ caption, head, rows }) {
  return (
    <table className="viz-table">
      <caption>{caption}</caption>
      <thead>
        <tr>{head.map((h) => <th key={h}>{h}</th>)}</tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i}>{r.map((c, j) => <td key={j} className={j ? "num" : ""}>{c}</td>)}</tr>
        ))}
      </tbody>
    </table>
  );
}
