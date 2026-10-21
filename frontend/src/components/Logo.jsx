// KRAIT mark: a hexagonal shield holding a banded krait. The serpent is one
// S-curve stroked twice: a light body, then a dashed dark overlay forming the
// snake's rings. With `animate`, anime.js draws the shield and body on load.
import { useEffect, useRef } from "react";
import anime from "animejs/lib/anime.es.js";
import { useReducedMotion } from "./fx.jsx";

const BODY = "M22.2 8.9 C 16.4 6.9, 10.4 9.3, 12.6 13.4 C 14.2 16.3, 21.6 15.2, 20.6 19.6 C 19.9 22.6, 15.4 23.6, 12.8 22.4";
const SHIELD = "M16 2.2 28 9.1v13.8L16 29.8 4 22.9V9.1Z";
const HEAD = "M13.6 21.2 C 11.8 20.4, 9.2 21.2, 9.3 22.6 C 9.4 24, 12 24.5, 13.7 23.6 Z";

export function LogoMark({ size = 28, title = "KRAIT", animate = false, className = "" }) {
  const ref = useRef(null);
  const reduced = useReducedMotion();
  useEffect(() => {
    if (!animate || reduced || !ref.current) return undefined;
    const svg = ref.current;
    const tl = anime.timeline({ easing: "easeInOutCubic" });
    tl.add({ targets: svg.querySelector(".lm-shield"), strokeDashoffset: [anime.setDashoffset, 0], duration: 900 })
      .add({ targets: svg.querySelector(".lm-body"), strokeDashoffset: [anime.setDashoffset, 0], duration: 700 }, "-=350")
      .add({ targets: svg.querySelectorAll(".lm-bands, .lm-head"), opacity: [0, 1], duration: 300 }, "-=150");
    return () => tl.pause();
  }, [animate, reduced]);

  return (
    <svg ref={ref} width={size} height={size} viewBox="0 0 32 32" role="img" aria-label={title} className={`logo-mark ${className}`}>
      <path className="lm-shield" d={SHIELD} fill="var(--logo-shield-fill)" stroke="var(--logo-shield)"
        strokeWidth="1.7" strokeLinejoin="round" />
      <path className="lm-body" d={BODY} fill="none" stroke="var(--logo-body)" strokeWidth="3.3" strokeLinecap="round" />
      <path className="lm-bands" d={BODY} fill="none" stroke="var(--logo-band)" strokeWidth="3.4" strokeLinecap="butt"
        strokeDasharray="1.7 3.1" strokeDashoffset="-3.2" />
      <path className="lm-head" d={HEAD} fill="var(--logo-body)" />
      <circle className="lm-head" cx="10.9" cy="22.35" r="0.62" fill="var(--logo-shield-fill)" />
    </svg>
  );
}

export function Logo({ size = 28, animate = false }) {
  return (
    <span className="logo">
      <LogoMark size={size} animate={animate} />
      <span className="logo-word">KRAIT</span>
    </span>
  );
}
