// Risk map: one hexagon per driver. Colour = verdict, fill strength = static
// risk score. Hover for details, click (or Enter) to open the driver.
import { useEffect, useMemo, useRef, useState } from "react";
import anime from "animejs/lib/anime.es.js";
import { VERDICT, VERDICT_COLOR } from "../lib/knowledge.js";
import { useReducedMotion } from "./fx.jsx";

function hexPoints(r) {
  return Array.from({ length: 6 }, (_, i) => {
    const a = (Math.PI / 180) * (60 * i - 90);
    return `${(r * Math.cos(a)).toFixed(2)},${(r * Math.sin(a)).toFixed(2)}`;
  }).join(" ");
}

export function HexMap({ drivers, selected, onSelect, maxWidth = 560 }) {
  const ref = useRef(null);
  const reduced = useReducedMotion();
  const [hover, setHover] = useState(null);
  const n = drivers.length;
  const r = n <= 12 ? 30 : n <= 40 ? 22 : 15;
  const w = Math.sqrt(3) * r;          // pointy-top hex width
  const gap = 4;
  const fit = Math.max(1, Math.floor((maxWidth - w / 2) / (w + gap)));
  const cols = Math.max(1, Math.min(n, fit, Math.max(4, Math.ceil(Math.sqrt(n * 1.5)))));
  const rows = Math.ceil(n / cols);
  const width = cols * (w + gap) + w / 2;
  const height = rows * (r * 1.5 + gap) + r / 2 + 4;

  const cells = useMemo(() => drivers.map((d, i) => {
    const row = Math.floor(i / cols);
    const col = i % cols;
    return {
      d,
      x: w / 2 + col * (w + gap) + (row % 2 ? (w + gap) / 2 : 0),
      y: r + 2 + row * (r * 1.5 + gap),
    };
  }), [drivers, cols, w, r]);

  useEffect(() => {
    if (reduced || !ref.current) return undefined;
    const a = anime({
      targets: ref.current.querySelectorAll(".hex-cell"),
      scale: [0.2, 1], opacity: [0, 1],
      delay: anime.stagger(22, { grid: [cols, rows], from: "center" }),
      duration: 650, easing: "easeOutElastic(1, .7)",
    });
    return () => a.pause();
  }, [n, cols, rows, reduced]);

  const pts = hexPoints(r);
  const tip = hover != null ? cells[hover] : null;

  return (
    <div className="hexmap" style={{ maxWidth: width }}>
      <svg ref={ref} viewBox={`0 0 ${width} ${height}`} width="100%" role="group" aria-label="Driver risk map">
        {cells.map(({ d, x, y }, i) => {
          const v = d.verdict?.verdict;
          const color = VERDICT_COLOR[v] || "#64748b";
          const score = d.assessment?.risk_score ?? 0;
          const strength = 0.18 + 0.62 * Math.min(1, score / 100);
          const on = d.artifact_id === selected;
          return (
            <g key={d.artifact_id} transform={`translate(${x} ${y})`}>
              <g className={`hex-cell${on ? " on" : ""}${v === "vulnerable" ? " hot" : ""}`}
                tabIndex={0} role="button" aria-label={`${d.name}: ${VERDICT[v]?.label || "no verdict"}, risk ${score}`}
                onClick={() => onSelect(d)} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), onSelect(d))}
                onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}
                onFocus={() => setHover(i)} onBlur={() => setHover(null)}>
                <polygon points={pts} fill={color} fillOpacity={strength} stroke={color} strokeOpacity={on ? 1 : 0.55}
                  strokeWidth={on ? 2.2 : 1.2} />
                {r >= 22 && <text className="hex-score" y="4" textAnchor="middle">{score}</text>}
              </g>
            </g>
          );
        })}
      </svg>
      {tip && (
        <div className="hex-tip" style={{ left: `${(tip.x / width) * 100}%`, top: `${(tip.y / height) * 100}%` }}>
          <strong>{tip.d.name}</strong>
          <span style={{ color: VERDICT_COLOR[tip.d.verdict?.verdict] }}>{VERDICT[tip.d.verdict?.verdict]?.label || "—"}</span>
          <span className="muted">risk {tip.d.assessment?.risk_score ?? "—"} · {(tip.d.assessment?.findings || []).length} findings</span>
        </div>
      )}
    </div>
  );
}
