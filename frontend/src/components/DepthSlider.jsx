// Codex-style depth control. Three detents; the track colour warms and the
// energy animation speeds up as depth rises. Drag, click a label, or use the
// arrow keys. Levels above `maxIndex` are locked with a reason.
import { useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Lock } from "lucide-react";
import { DEPTHS } from "../lib/knowledge.js";

const BARS = 14;
const SPEED = { 1: "2.6s", 2: "1.35s", 3: "0.7s" };

export function DepthSlider({ index, onChange, maxIndex = DEPTHS.length - 1, lockedReason }) {
  const track = useRef(null);
  const [dragging, setDragging] = useState(false);
  const level = DEPTHS[index];
  const pct = (index / (DEPTHS.length - 1)) * 100;
  const lit = Math.round(((index + 1) / DEPTHS.length) * BARS);

  const pick = (i) => onChange(Math.max(0, Math.min(maxIndex, i)));
  const fromPointer = (clientX) => {
    const r = track.current.getBoundingClientRect();
    const ratio = Math.min(1, Math.max(0, (clientX - r.left) / r.width));
    pick(Math.round(ratio * (DEPTHS.length - 1)));
  };

  const onKey = (e) => {
    const k = e.key;
    if (k === "ArrowRight" || k === "ArrowUp") { e.preventDefault(); pick(index + 1); }
    if (k === "ArrowLeft" || k === "ArrowDown") { e.preventDefault(); pick(index - 1); }
    if (k === "Home") { e.preventDefault(); pick(0); }
    if (k === "End") { e.preventDefault(); pick(maxIndex); }
  };

  return (
    <div className={`dslider lv-${index}${dragging ? " dragging" : ""}`}
      style={{ "--a": level.a, "--b": level.b, "--speed": SPEED[level.energy] }}>
      <div className="ds-top">
        <div className="ds-readout">
          <span className="ds-eyebrow">Scan depth</span>
          <AnimatePresence mode="wait" initial={false}>
            <motion.span key={level.id} className={`ds-level${index === DEPTHS.length - 1 ? " ultra" : ""}`}
              initial={{ y: 10, opacity: 0, filter: "blur(4px)" }} animate={{ y: 0, opacity: 1, filter: "blur(0px)" }}
              exit={{ y: -10, opacity: 0, filter: "blur(4px)" }} transition={{ duration: 0.22 }}>
              {level.label}
            </motion.span>
          </AnimatePresence>
        </div>
        <div className="ds-meter" aria-hidden="true">
          {Array.from({ length: BARS }, (_, i) => (
            <span key={i} className={i < lit ? "on" : ""} style={{ "--i": i, "--h": `${30 + ((i * 37) % 70)}%` }} />
          ))}
        </div>
      </div>

      <div
        ref={track}
        className="ds-track"
        role="slider"
        tabIndex={0}
        aria-label="Scan depth"
        aria-valuemin={0}
        aria-valuemax={maxIndex}
        aria-valuenow={index}
        aria-valuetext={`${level.label}: ${level.detail}`}
        onKeyDown={onKey}
        onPointerDown={(e) => { e.currentTarget.setPointerCapture(e.pointerId); setDragging(true); fromPointer(e.clientX); }}
        onPointerMove={(e) => dragging && fromPointer(e.clientX)}
        onPointerUp={() => setDragging(false)}
        onPointerCancel={() => setDragging(false)}
      >
        <div className="ds-rail" />
        <motion.div className="ds-fill" animate={{ width: `${pct}%` }}
          transition={{ type: "spring", stiffness: 320, damping: 32 }} />
        {DEPTHS.map((d, i) => (
          <span key={d.id} className={`ds-tick${i <= index ? " passed" : ""}${i > maxIndex ? " locked" : ""}`}
            style={{ left: `${(i / (DEPTHS.length - 1)) * 100}%` }} />
        ))}
        <motion.div className="ds-thumb" animate={{ left: `${pct}%` }}
          transition={{ type: "spring", stiffness: 320, damping: 30 }}>
          <span className="ds-thumb-core" />
        </motion.div>
      </div>

      <div className="ds-stops">
        {DEPTHS.map((d, i) => {
          const locked = i > maxIndex;
          return (
            <button key={d.id} type="button" className={`ds-stop${i === index ? " on" : ""}${locked ? " locked" : ""}`}
              style={{ "--a": d.a, "--b": d.b }} onClick={() => !locked && pick(i)} disabled={locked}
              title={locked ? lockedReason : d.detail}>
              {locked && <Lock size={11} />}
              <span className="ds-stop-name">{d.label}</span>
              <span className="ds-stop-time">{d.time}</span>
            </button>
          );
        })}
      </div>

      <AnimatePresence mode="wait" initial={false}>
        <motion.p key={level.id} className="ds-detail"
          initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -4 }}
          transition={{ duration: 0.18 }}>
          {level.detail}
        </motion.p>
      </AnimatePresence>
      {maxIndex < DEPTHS.length - 1 && lockedReason && <p className="ds-locked-note"><Lock size={11} /> {lockedReason}</p>}
    </div>
  );
}
