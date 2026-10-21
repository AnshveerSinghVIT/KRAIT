// Inline-SVG charts. No chart library: these read CSS variables so they match
// the theme in light and dark, and every series has a text label so the chart
// is legible without relying on colour alone.
import { useState } from "react";

const TONE_VAR = {
  crit: "var(--crit)", high: "var(--high)", warn: "var(--warn)",
  ok: "var(--ok)", accent: "var(--accent)", muted: "var(--chart-muted)",
};

export function Donut({ segments, size = 136, thickness = 18, centerLabel, centerSub }) {
  const total = segments.reduce((s, x) => s + x.value, 0);
  const r = (size - thickness) / 2;
  const c = 2 * Math.PI * r;
  let offset = 0;
  return (
    <div className="donut">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img"
        aria-label={segments.map((s) => `${s.label}: ${s.value}`).join(", ")}>
        <g transform={`rotate(-90 ${size / 2} ${size / 2})`}>
          <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--chart-track)" strokeWidth={thickness} />
          {total > 0 && segments.filter((s) => s.value > 0).map((s) => {
            const len = (s.value / total) * c;
            const el = (
              <circle key={s.label} cx={size / 2} cy={size / 2} r={r} fill="none"
                stroke={TONE_VAR[s.tone] || TONE_VAR.muted} strokeWidth={thickness}
                strokeDasharray={`${len} ${c - len}`} strokeDashoffset={-offset} strokeLinecap="butt">
                <title>{`${s.label}: ${s.value}`}</title>
              </circle>
            );
            offset += len;
            return el;
          })}
        </g>
        {centerLabel != null && (
          <text x="50%" y="48%" textAnchor="middle" className="donut-center">{centerLabel}</text>
        )}
        {centerSub && <text x="50%" y="62%" textAnchor="middle" className="donut-sub">{centerSub}</text>}
      </svg>
      <ul className="donut-legend">
        {segments.map((s) => (
          <li key={s.label}>
            <span className="swatch" style={{ background: TONE_VAR[s.tone] || TONE_VAR.muted }} />
            <span className="legend-label">{s.label}</span>
            <span className="legend-value">{s.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// Rows of labelled horizontal bars; optional per-row stacking by segments.
export function BarRows({ rows, max, formatValue = (v) => v }) {
  const [hover, setHover] = useState(null);
  const top = max ?? Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="bar-rows">
      {rows.map((row) => (
        <li key={row.label} className={hover === row.label ? "on" : ""}
          onMouseEnter={() => setHover(row.label)} onMouseLeave={() => setHover(null)}>
          <span className="bar-label" title={row.label}>{row.label}</span>
          <span className="bar-track">
            {row.segments
              ? row.segments.map((seg, i) => (
                  <span key={i} className="bar-seg" title={`${seg.label}: ${seg.value}`}
                    style={{ width: `${(seg.value / top) * 100}%`, background: TONE_VAR[seg.tone] || TONE_VAR.accent }} />
                ))
              : <span className="bar-seg" style={{ width: `${(row.value / top) * 100}%`,
                  background: TONE_VAR[row.tone] || TONE_VAR.accent }} />}
          </span>
          <span className="bar-value">{formatValue(row.value)}</span>
        </li>
      ))}
    </ul>
  );
}
