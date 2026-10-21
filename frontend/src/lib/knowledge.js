// Display labels. Explanatory text for findings comes from the backend
// (capability catalog descriptions, AI analysis), not from the UI.

export const VERDICT = {
  vulnerable: { label: "Vulnerable", tone: "crit" },
  inconclusive: { label: "Needs review", tone: "warn" },
  not_vulnerable: { label: "No issue found", tone: "ok" },
};

export const VERDICT_ORDER = ["vulnerable", "inconclusive", "not_vulnerable"];

export const TIER = {
  observed: { label: "Observed", rank: 0 },
  exposed: { label: "Exposed", rank: 1 },
  reachable: { label: "Reachable", rank: 2 },
  unprotected: { label: "Unprotected", rank: 3 },
  known_vulnerable: { label: "Known vulnerable", rank: 4 },
};

export const BAND = {
  critical: { label: "Critical", tone: "crit" },
  high: { label: "High", tone: "high" },
  medium: { label: "Medium", tone: "warn" },
  low: { label: "Low", tone: "ok" },
  info: { label: "Info", tone: "muted" },
};

export const EVIDENCE_KIND = {
  ghidra: "Code path",
  yara: "Detection rule",
  import: "Import",
  string: "String",
};

// Scan depth levels. Each level has its own colour pair (a → b) and energy
// (animation speed/intensity); the slider, start button and progress visuals
// all take on the selected level, so depth is legible without reading.
export const DEPTHS = [
  { id: "quick", mode: "fast", ai: false, label: "Quick", time: "seconds",
    detail: "Reads imports, strings and detection rules. No code tracing.",
    a: "#38bdf8", b: "#22d3ee", energy: 1 },
  { id: "deep", mode: "deep", ai: false, label: "Deep", time: "~30 s / driver",
    detail: "Adds Ghidra code-path tracing: which handlers reach which APIs.",
    a: "#818cf8", b: "#a855f7", energy: 2 },
  { id: "deep-ai", mode: "deep", ai: true, label: "Deep + AI", time: "~35 s / driver",
    detail: "Combines Ghidra request paths with a Gemini verdict that cites its evidence.",
    a: "#f59e0b", b: "#f43f5e", energy: 3 },
];

// Verdict colours used by charts and the risk map.
export const VERDICT_COLOR = {
  vulnerable: "#f43f5e",
  inconclusive: "#f5b544",
  not_vulnerable: "#2dd4bf",
};
