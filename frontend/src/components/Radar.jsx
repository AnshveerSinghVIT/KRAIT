// Live scan scope: rotating sweep, the KRAIT mark at the centre, one blip per
// driver placed on a golden-angle spiral. Blips light up as drivers finish and
// the one being analysed pulses. Purely presentational.
import { LogoMark } from "./Logo.jsx";

const GOLDEN = Math.PI * (3 - Math.sqrt(5));

export function Radar({ total = 0, done = 0, size = 300 }) {
  const c = size / 2;
  const count = Math.min(Math.max(total, 0), 120);
  const blips = Array.from({ length: count }, (_, i) => {
    const r = (0.32 + 0.6 * Math.sqrt((i + 0.5) / Math.max(count, 1))) * c * 0.92;
    const t = i * GOLDEN;
    return { x: c + r * Math.cos(t), y: c + r * Math.sin(t), state: i < done ? "done" : i === done ? "now" : "todo" };
  });

  return (
    <div className="radar" style={{ width: size, height: size }}>
      <div className="radar-sweep" />
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        {[0.32, 0.56, 0.8, 0.98].map((k) => (
          <circle key={k} cx={c} cy={c} r={c * k} className="radar-ring" />
        ))}
        <line x1={c} y1={c * 0.04} x2={c} y2={size - c * 0.04} className="radar-axis" />
        <line x1={c * 0.04} y1={c} x2={size - c * 0.04} y2={c} className="radar-axis" />
        {blips.map((b, i) => (
          <g key={i} className={`blip ${b.state}`} transform={`translate(${b.x} ${b.y})`}>
            {b.state === "now" && <circle r="11" className="blip-halo" />}
            <circle r={b.state === "todo" ? 2.2 : 3.4} className="blip-dot" />
          </g>
        ))}
      </svg>
      <div className="radar-core"><LogoMark size={46} /></div>
    </div>
  );
}
