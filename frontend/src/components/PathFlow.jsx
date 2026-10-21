// Code-path diagram: Program -> Device -> Handler -> Kernel API. Edges draw in
// sequence; the final edge shows whether an access check sits on the path.
import { useEffect, useRef } from "react";
import anime from "animejs/lib/anime.es.js";
import { AppWindow, Cpu, FunctionSquare, HardDrive, ShieldCheck, ShieldOff } from "lucide-react";
import { useReducedMotion } from "./fx.jsx";

function Node({ icon: Icon, kind, label, mono }) {
  const kindLabel = { api: "Kernel API", fn: "Handler", dev: "Device", app: "Caller" }[kind] || kind;
  return (
    <div className={`pf-node pf-${kind}`}>
      <Icon size={15} strokeWidth={1.7} />
      <div className="pf-text">
        <span className="pf-kind">{kindLabel}</span>
        <span className={`pf-label${mono ? " mono" : ""}`} title={label}>{label}</span>
      </div>
    </div>
  );
}

function Edge({ last, danger }) {
  return (
    <div className={`pf-edge${last ? (danger ? " danger" : " safe") : ""}`} aria-hidden="true">
      <span className="pf-line" />
      <span className="pf-head" />
    </div>
  );
}

export function PathFlow({ fn, api, checked }) {
  const ref = useRef(null);
  const reduced = useReducedMotion();
  useEffect(() => {
    if (reduced || !ref.current) return undefined;
    const a = anime({
      targets: ref.current.querySelectorAll(".pf-node, .pf-edge"),
      opacity: [0, 1], translateX: [-6, 0],
      delay: anime.stagger(90), duration: 420, easing: "easeOutQuad",
    });
    return () => a.pause();
  }, [fn, api, checked, reduced]);

  return (
    <div className="pathflow" ref={ref}>
      <Node icon={AppWindow} kind="app" label="User-mode program" />
      <Edge />
      <Node icon={HardDrive} kind="dev" label="Device interface" />
      <Edge />
      <Node icon={FunctionSquare} kind="fn" label={fn || "handler"} mono />
      <Edge last danger={!checked} />
      <Node icon={Cpu} kind="api" label={api} mono />
      <div className={`pf-gate ${checked ? "safe" : "danger"}`}>
        {checked ? <><ShieldCheck size={13} /> access check on path</> : <><ShieldOff size={13} /> no access check found</>}
      </div>
    </div>
  );
}
