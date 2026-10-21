import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { ArrowRight, FileUp, FolderInput, Loader2, PackageOpen, Route, Scale, Sparkles, X, FileBox } from "lucide-react";
import { api, ApiError } from "../api.js";
import { DEPTHS } from "../lib/knowledge.js";
import { bytes } from "../lib/format.js";
import { navigate } from "../lib/router.js";
import { DepthSlider } from "../components/DepthSlider.jsx";
import { SplitText } from "../components/fx.jsx";

const STEPS = {
  quick: [
    { icon: PackageOpen, title: "Unpack", text: "Installers and archives are opened recursively to find drivers." },
    { icon: Route, title: "Inspect", text: "Imports, strings and reviewed rules surface risky capabilities." },
    { icon: Scale, title: "Triage", text: "Each driver gets a verdict with the static evidence behind it." },
  ],
  deep: [
    { icon: PackageOpen, title: "Unpack", text: "Installers and archives are opened recursively to find drivers." },
    { icon: Route, title: "Trace", text: "Ghidra follows request handlers to sensitive kernel APIs." },
    { icon: Scale, title: "Review", text: "See the detected checks and code paths behind each verdict." },
  ],
  ai: [
    { icon: PackageOpen, title: "Unpack", text: "Installers and archives are opened recursively to find drivers." },
    { icon: Route, title: "Trace", text: "Ghidra follows request handlers to sensitive kernel APIs." },
    { icon: Scale, title: "Decide", text: "AI weighs the recovered paths and cites its supporting evidence." },
  ],
};

export default function Scan({ config, onDepth }) {
  const [source, setSource] = useState("upload");
  const [file, setFile] = useState(null);
  const [path, setPath] = useState("");
  const [depth, setDepthState] = useState(1);
  const [depthTouched, setDepthTouched] = useState(false);
  const [over, setOver] = useState(false);
  const [progress, setProgress] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const inputRef = useRef(null);
  const aiAvailable = !!config?.ai_available;
  const ghidraAvailable = !!config?.ghidra_available;
  const maxIndex = !config ? 1 : !ghidraAvailable ? 0
    : aiAvailable ? DEPTHS.length - 1 : DEPTHS.length - 2;
  const level = DEPTHS[depth];
  const steps = level.ai ? STEPS.ai : level.mode === "deep" ? STEPS.deep : STEPS.quick;
  const ready = source === "upload" ? !!file : path.trim().length > 0;

  useEffect(() => {
    if (depthTouched || !config) return;
    const preferred = !ghidraAvailable ? 0 : aiAvailable ? DEPTHS.length - 1 : 1;
    setDepthState(preferred);
    onDepth?.(DEPTHS[preferred]);
  }, [aiAvailable, config, depthTouched, ghidraAvailable, onDepth]);

  const setDepth = (i) => {
    setDepthTouched(true);
    setDepthState(i);
    onDepth?.(DEPTHS[i]);
  };
  const lockedReason = !ghidraAvailable
    ? "Deep mode requires Ghidra. See System for setup."
    : config?.ai_unavailable_reason || "AI needs a configured Gemini API key.";

  async function start() {
    if (!ready || busy) return;
    setError(""); setBusy(true); setProgress(null);
    try {
      const res = source === "upload"
        ? await api.scanUpload(file, { mode: level.mode, ai: level.ai, onProgress: setProgress })
        : await api.scanPath(path.trim(), level.mode, level.ai);
      navigate({ page: "job", job: res.job_id });
    } catch (err) {
      if (err?.name !== "AbortError") setError(err instanceof ApiError ? err.message : String(err));
      setBusy(false); setProgress(null);
    }
  }

  return (
    <div className="scan" style={{ "--a": level.a, "--b": level.b }}>
      <section className="hero">
        <motion.span className="eyebrow" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.1 }}>
          Windows kernel driver analysis
        </motion.span>
        <SplitText className="hero-title" text="Find the vulnerable driver *before* anyone else does." />
        <motion.p className="hero-sub" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.45 }}>
          {level.mode === "deep"
            ? <>Drop a driver, installer or archive. KRAIT unpacks it and uses Ghidra to trace request paths to sensitive kernel APIs{level.ai ? ", then adds an evidence-cited AI verdict" : ""}.</>
            : "Drop a driver, installer or archive. KRAIT unpacks it and checks driver imports, strings and reviewed detection rules."}
        </motion.p>
      </section>

      <motion.section className="launch" initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.55, type: "spring", stiffness: 200, damping: 24 }}>
        <div className="source-switch" role="tablist" aria-label="Input source">
          {[["upload", FileUp, "Upload"], ["path", FolderInput, "Server path"]].map(([id, Icon, label]) => (
            <button key={id} role="tab" aria-selected={source === id} className={source === id ? "on" : ""}
              onClick={() => setSource(id)}>
              {source === id && <motion.span layoutId="src-pill" className="src-pill" transition={{ type: "spring", stiffness: 400, damping: 34 }} />}
              <Icon size={14} /><span>{label}</span>
            </button>
          ))}
        </div>

        {source === "upload" ? (
          <div
            className={`portal${over ? " over" : ""}${file ? " filled" : ""}`}
            role="button" tabIndex={0} aria-label="Choose a file to scan"
            onClick={() => !file && inputRef.current?.click()}
            onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), inputRef.current?.click())}
            onDragOver={(e) => { e.preventDefault(); setOver(true); }}
            onDragLeave={() => setOver(false)}
            onDrop={(e) => { e.preventDefault(); setOver(false); if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]); }}
          >
            <span className="portal-ring" aria-hidden="true" />
            <input ref={inputRef} type="file" hidden onChange={(e) => setFile(e.target.files[0] || null)} />
            <AnimatePresence mode="wait" initial={false}>
              {file ? (
                <motion.div key="file" className="file-chip" initial={{ scale: 0.92, opacity: 0 }}
                  animate={{ scale: 1, opacity: 1 }} exit={{ scale: 0.92, opacity: 0 }}>
                  <FileBox size={22} />
                  <div className="file-meta">
                    <strong title={file.name}>{file.name}</strong>
                    <span>{bytes(file.size)}</span>
                  </div>
                  <button className="chip-x" aria-label="Remove file" onClick={(e) => { e.stopPropagation(); setFile(null); }}>
                    <X size={15} />
                  </button>
                </motion.div>
              ) : (
                <motion.div key="empty" className="portal-empty" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                  <span className="portal-icon"><FileUp size={22} /></span>
                  <strong>{over ? "Release to add" : "Drop a file, or click to browse"}</strong>
                  <span>.sys · .zip · .cab · .msi · .exe · .inf</span>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        ) : (
          <label className="path-input">
            <span>Path on the machine running KRAIT</span>
            <input type="text" value={path} placeholder={"C:\\drivers\\vendor-package"} spellCheck={false}
              onChange={(e) => setPath(e.target.value)} onKeyDown={(e) => e.key === "Enter" && start()} />
          </label>
        )}

        <DepthSlider index={depth} onChange={setDepth} maxIndex={maxIndex}
          lockedReason={lockedReason} />
        {level.ai && config?.ai_available && (
          <p className="ds-provider-note"><Sparkles size={12} /> AI provider: {config.ai_provider} · {config.ai_model}</p>
        )}

        <AnimatePresence>
          {error && (
            <motion.p className="form-error" role="alert" initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }} exit={{ opacity: 0, height: 0 }}>{error}</motion.p>
          )}
        </AnimatePresence>

        <button className="launch-btn" disabled={!ready || busy} onClick={start}>
          <span className="launch-shine" aria-hidden="true" />
          {busy
            ? <><Loader2 size={18} className="spin" /> {progress != null ? `Uploading ${Math.round(progress * 100)}%` : "Starting"}</>
            : <>Run {level.label} scan <ArrowRight size={18} /></>}
          {busy && progress != null && <span className="launch-progress" style={{ width: `${progress * 100}%` }} />}
        </button>
      </motion.section>

      <section className="how" aria-label="How KRAIT works">
        {steps.map(({ icon: Icon, title, text }, i) => (
          <motion.div key={title} className="how-step" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.8 + i * 0.12 }}>
            <span className="how-num">0{i + 1}</span>
            <Icon size={18} strokeWidth={1.6} />
            <strong>{title}</strong>
            <p>{text}</p>
          </motion.div>
        ))}
      </section>
    </div>
  );
}
