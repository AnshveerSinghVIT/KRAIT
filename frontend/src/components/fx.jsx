// Visual effects shared by pages. All of them respect prefers-reduced-motion:
// with it set, numbers render final values and nothing moves.
import { useEffect, useRef, useState } from "react";
import anime from "animejs/lib/anime.es.js";
import { motion } from "motion/react";

export function useReducedMotion() {
  const [reduced, setReduced] = useState(
    () => typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const on = () => setReduced(mq.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return reduced;
}

// Animated number. Re-animates from the previous value when `value` changes.
export function CountUp({ value, duration = 900, decimals = 0, suffix = "" }) {
  const ref = useRef(null);
  const last = useRef(0);
  const reduced = useReducedMotion();
  useEffect(() => {
    const el = ref.current;
    if (!el || value == null || Number.isNaN(value)) return undefined;
    if (reduced) { el.textContent = value.toFixed(decimals) + suffix; last.current = value; return undefined; }
    const obj = { v: last.current };
    const a = anime({
      targets: obj, v: value, duration, easing: "easeOutExpo", round: decimals ? 10 ** decimals : 1,
      update: () => { el.textContent = Number(obj.v).toFixed(decimals) + suffix; },
    });
    last.current = value;
    return () => a.pause();
  }, [value, duration, decimals, suffix, reduced]);
  return <span ref={ref} className="countup">{value == null ? "—" : (0).toFixed(decimals) + suffix}</span>;
}

// Headline that reveals word by word. `children` is a string; wrap a word in
// *asterisks* to render it in the serif italic accent.
export function SplitText({ text, as: Tag = "h1", className = "", delay = 0 }) {
  const words = text.split(" ");
  return (
    <Tag className={className} aria-label={text.replace(/\*/g, "")}>
      {words.map((w, i) => {
        const accent = /^\*.*\*[.,!?]?$/.test(w);
        const clean = w.replace(/\*/g, "");
        // The space must sit outside the clipped inline-block, or it collapses.
        return (
          <span key={i}>
            <span className="split-word" aria-hidden="true">
              <motion.span
                className={accent ? "serif-accent" : undefined}
                initial={{ y: "105%", opacity: 0 }}
                animate={{ y: "0%", opacity: 1 }}
                transition={{ delay: delay + i * 0.055, type: "spring", stiffness: 260, damping: 26 }}
              >
                {clean}
              </motion.span>
            </span>
            {i < words.length - 1 ? " " : ""}
          </span>
        );
      })}
    </Tag>
  );
}

// Mouse-follow highlight: sets --mx/--my on the element; CSS draws the glow.
export function useSpotlight() {
  const ref = useRef(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return undefined;
    const move = (e) => {
      const r = el.getBoundingClientRect();
      el.style.setProperty("--mx", `${e.clientX - r.left}px`);
      el.style.setProperty("--my", `${e.clientY - r.top}px`);
    };
    el.addEventListener("pointermove", move);
    return () => el.removeEventListener("pointermove", move);
  }, []);
  return ref;
}

// Fixed backdrop: two slowly drifting colour fields and a faint hex lattice,
// masked to fade out toward the bottom. Pure CSS animation (GPU transforms).
export function Ambient({ tint }) {
  return (
    <div className="ambient" aria-hidden="true" style={tint ? { "--amb-a": tint.a, "--amb-b": tint.b } : undefined}>
      <div className="amb-field amb-1" />
      <div className="amb-field amb-2" />
      <svg className="amb-hex" width="100%" height="100%">
        <defs>
          <pattern id="hexgrid" width="28" height="48.5" patternUnits="userSpaceOnUse" patternTransform="scale(1.1)">
            <path d="M14 0 28 8.08v16.17L14 32.33 0 24.25V8.08Z M14 32.33V48.5" fill="none" stroke="currentColor" strokeWidth="0.6" />
          </pattern>
        </defs>
        <rect width="100%" height="100%" fill="url(#hexgrid)" />
      </svg>
    </div>
  );
}
