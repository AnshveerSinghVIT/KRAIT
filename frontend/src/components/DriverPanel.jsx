import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { AnimatePresence, motion } from "motion/react";
import { X, Sparkles, Copy, Check, ChevronDown } from "lucide-react";
import { TIER, VERDICT, VERDICT_COLOR, EVIDENCE_KIND } from "../lib/knowledge.js";
import { shortHash } from "../lib/format.js";
import { PathFlow } from "./PathFlow.jsx";

const LADDER = ["observed", "exposed", "reachable", "unprotected", "known_vulnerable"];
const LADDER_HELP = {
  observed: "The capability exists in the driver's code.",
  exposed: "…and the driver offers a device that programs can open.",
  reachable: "…and a request handler's code reaches it (a check was found).",
  unprotected: "…reachable with no access check found on the path.",
  known_vulnerable: "A reviewed detection rule identifies this exact driver.",
};
const KIND_RANK = { ghidra: 0, yara: 1, import: 2, string: 3 };
const isCleanup = (api) => /unmap|free|unregister|remove|close/i.test(api || "");

// Distinct handler -> API paths from the Ghidra evidence of one finding.
function parsePaths(evidence) {
  const seen = new Set();
  const out = [];
  for (const e of evidence) {
    if (e.kind !== "ghidra") continue;
    const fn = /via\s+([A-Za-z0-9_]+)/.exec(e.detail)?.[1];
    const api = /^(\w+)\s+called/.exec(e.detail)?.[1];
    const key = `${fn}>${api}`;
    if (!api || seen.has(key)) continue;
    seen.add(key);
    out.push({ key, fn, api, site: e.location, checked: !/no .*check/i.test(e.detail) });
  }
  return out.sort((a, b) => isCleanup(a.api) - isCleanup(b.api));
}

function Ladder({ tier }) {
  const at = LADDER.indexOf(tier);
  return (
    <ol className="ladder" aria-label={`Confidence: ${TIER[tier]?.label || tier}`}>
      {LADDER.map((t, i) => (
        <li key={t} className={`${i <= at ? "lit" : ""}${i === at ? " at" : ""}${i >= 3 ? " hot" : ""}`}
          title={`${TIER[t].label}: ${LADDER_HELP[t]}`}>
          <span className="ladder-bar" />
          <span className="ladder-label">{TIER[t].label}</span>
        </li>
      ))}
    </ol>
  );
}

function Evidence({ evidence, cited }) {
  const [open, setOpen] = useState(false);
  const ordered = [...evidence].sort(
    (a, b) => (cited.has(b.id) - cited.has(a.id)) || (KIND_RANK[a.kind] ?? 9) - (KIND_RANK[b.kind] ?? 9));
  return (
    <div className="ev">
      <button className="ev-toggle" onClick={() => setOpen(!open)} aria-expanded={open}>
        <ChevronDown size={14} className={open ? "rot" : ""} /> Evidence <span className="count">{evidence.length}</span>
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.ul className="ev-list" initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}>
            {ordered.map((e) => (
              <li key={e.id} className={cited.has(e.id) ? "cited" : ""}>
                <span className="ev-kind">{EVIDENCE_KIND[e.kind] || e.kind}{cited.has(e.id) && <em> · AI cited</em>}</span>
                <span className="ev-detail">{e.detail}</span>
                {e.location && <code className="ev-loc">{e.location}</code>}
              </li>
            ))}
          </motion.ul>
        )}
      </AnimatePresence>
    </div>
  );
}

function Finding({ f, note, cited, index }) {
  const paths = parsePaths(f.evidence || []);
  const [pick, setPick] = useState(0);
  const path = paths[Math.min(pick, paths.length - 1)];
  return (
    <motion.article className="finding" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}
      transition={{ delay: 0.15 + index * 0.06 }}>
      <header className="finding-head">
        <h3>{f.title}</h3>
        <span className="finding-score">{f.score}</span>
      </header>
      <Ladder tier={f.tier} />
      <p className="finding-desc">{f.description}</p>
      {f.rationale && <p className="finding-why"><span>Why it matters</span>{f.rationale}</p>}
      {path && (
        <div className="finding-paths">
          {paths.length > 1 && (
            <div className="path-chips" role="tablist" aria-label="Code paths">
              {paths.slice(0, 6).map((p, i) => {
                const nth = paths.slice(0, i + 1).filter((q) => q.api === p.api).length;
                const dup = paths.filter((q) => q.api === p.api).length > 1;
                return (
                  <button key={p.key} role="tab" aria-selected={i === pick} className={i === pick ? "on" : ""}
                    onClick={() => setPick(i)} title={`${p.fn || "handler"} → ${p.api}${p.site ? ` at ${p.site}` : ""}`}>
                    {p.api}{dup && <sup>{nth}</sup>}
                  </button>
                );
              })}
              {paths.length > 6 && <span className="muted">+{paths.length - 6}</span>}
            </div>
          )}
          <PathFlow fn={path.fn} api={path.api} checked={path.checked} />
          {path.site && <span className="path-site">call site <code>{path.site}</code></span>}
        </div>
      )}
      {note && <p className="ai-note"><Sparkles size={13} /><span>{note}</span></p>}
      <Evidence evidence={f.evidence || []} cited={cited} />
    </motion.article>
  );
}

function ConfidenceRing({ value, color }) {
  const r = 26;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(1, value ?? 0));
  return (
    <svg width="64" height="64" viewBox="0 0 64 64" className="conf-ring" aria-label={`${Math.round(pct * 100)}% confidence`}>
      <circle cx="32" cy="32" r={r} className="sr-track" />
      <motion.circle cx="32" cy="32" r={r} fill="none" stroke={color} strokeWidth="4" strokeLinecap="round"
        transform="rotate(-90 32 32)" strokeDasharray={c} initial={{ strokeDashoffset: c }}
        animate={{ strokeDashoffset: c * (1 - pct) }} transition={{ duration: 1, ease: [0.22, 1, 0.36, 1] }} />
      <text x="32" y="36" textAnchor="middle" className="conf-num">{Math.round(pct * 100)}%</text>
    </svg>
  );
}

export function DriverPanel({ driver, onClose }) {
  const [copied, setCopied] = useState(false);
  const a = driver.assessment || {};
  const v = driver.verdict || {};
  const color = VERDICT_COLOR[v.verdict] || "#94a3b8";
  const cited = new Set(v.cited_evidence_ids || []);
  const notes = Object.fromEntries((v.per_finding || []).map((p) => [p.category, p.assessment]));
  const findings = a.findings || [];

  const copy = async () => {
    try { await navigator.clipboard.writeText(driver.sha256); setCopied(true); setTimeout(() => setCopied(false), 1400); }
    catch { /* clipboard unavailable (insecure context); ignore */ }
  };

  // Escape closes the sheet.
  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  // Rendered into <body>: the page transition wrapper keeps a CSS filter, which
  // would otherwise become the containing block for this fixed-position sheet.
  return createPortal(
    <>
      <motion.div className="sheet-backdrop" onClick={onClose} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} />
      <motion.aside className="sheet" aria-label={`${driver.name} details`} style={{ "--vc": color }}
        initial={{ x: "100%" }} animate={{ x: 0 }} exit={{ x: "100%" }}
        transition={{ type: "spring", stiffness: 300, damping: 34 }}>
        <header className="sheet-head">
          <div className="sheet-id">
            <h2 title={driver.name}>{driver.name}</h2>
            <button className="hash" onClick={copy} title="Copy SHA-256">
              <code>{shortHash(driver.sha256)}</code>{copied ? <Check size={12} /> : <Copy size={12} />}
            </button>
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Close"><X size={18} /></button>
        </header>

        <div className="sheet-body">
          <section className="verdict">
            <ConfidenceRing value={v.confidence} color={color} />
            <div className="verdict-main">
              <span className="verdict-word">{VERDICT[v.verdict]?.label || "No verdict"}</span>
              <span className="verdict-src">{v.source === "llm" ? <><Sparkles size={12} /> AI verdict · {v.model}</> : "Rule-based verdict"}</span>
            </div>
          </section>
          {v.rationale && <p className="verdict-why">{v.rationale}</p>}
          {v.fallback_reason && <p className="verdict-fallback">{v.fallback_reason}</p>}
          {driver.ghidra && !driver.ghidra.ok && (
            <p className="verdict-fallback">Ghidra could not analyze this driver: {driver.ghidra.reason || "unknown error"}</p>
          )}
          {driver.ghidra?.ok && !driver.ghidra.dispatch_resolved && (
            <p className="verdict-fallback">Ghidra ran, but could not recover a request handler. The verdict has no confirmed user-request code path.</p>
          )}

          <div className="facts">
            <span><b>{a.risk_score ?? "—"}</b>/100 risk</span>
            <span><b>{a.exposes_interface ? "Exposed" : "No"}</b> device interface</span>
            <span><b>{(a.protections || []).length || "No"}</b> protections seen</span>
          </div>
          {(a.device_names || []).length > 0 && (
            <div className="devices">{a.device_names.slice(0, 4).map((n) => <code key={n}>{n}</code>)}</div>
          )}

          <span className="eyebrow">Findings · {findings.length}</span>
          {findings.length === 0
            ? <p className="muted">No catalogued capabilities were found in this driver.</p>
            : findings.map((f, i) => <Finding key={f.category} f={f} note={notes[f.category]} cited={cited} index={i} />)}

          {(driver.origins || []).length > 0 && (
            <div className="origins">
              <span className="eyebrow">Found at</span>
              {driver.origins.map((chain, i) => <code key={i}>{chain.map((x) => x.name).join(" › ")}</code>)}
            </div>
          )}
        </div>
      </motion.aside>
    </>,
    document.body,
  );
}
