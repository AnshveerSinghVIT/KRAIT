import { Component } from "react";
import { AlertTriangle, RefreshCw, WifiOff } from "lucide-react";
import { BAND, TIER, VERDICT } from "../lib/knowledge.js";

export function Pill({ tone = "muted", children, title }) {
  return <span className={`pill pill-${tone}`} title={title}>{children}</span>;
}

export function VerdictPill({ verdict }) {
  const v = VERDICT[verdict];
  return <Pill tone={v?.tone || "muted"}>{v?.label || "—"}</Pill>;
}

export function TierPill({ tier }) {
  const t = TIER[tier];
  const tone = { unprotected: "crit", known_vulnerable: "crit", reachable: "high", exposed: "warn" }[tier] || "muted";
  return <Pill tone={tone} title={`Confidence tier: ${t?.label || tier}`}>{t?.label || tier}</Pill>;
}

export function BandPill({ band }) {
  const b = BAND[band];
  return <Pill tone={b?.tone || "muted"}>{b?.label || band || "—"}</Pill>;
}

export function Stat({ value, label, hint, tone }) {
  return (
    <div className={`stat-tile${tone ? ` tone-${tone}` : ""}`}>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

// Horizontal bar for a labelled value, used in metric panels.
export function Meter({ label, value, max, display, tone = "accent" }) {
  const w = max > 0 ? Math.max(2, (value / max) * 100) : 0;
  return (
    <div className="meter">
      <div className="meter-head">
        <span>{label}</span>
        <span className="meter-value">{display ?? value}</span>
      </div>
      <div className="meter-track"><div className={`meter-fill fill-${tone}`} style={{ width: `${w}%` }} /></div>
    </div>
  );
}

export function Empty({ icon: Icon, title, children }) {
  return (
    <div className="empty-state">
      {Icon && <Icon size={28} strokeWidth={1.5} />}
      <p className="empty-title">{title}</p>
      {children && <p className="empty-body">{children}</p>}
    </div>
  );
}

export function Spinner({ label }) {
  return (
    <div className="spinner-row" role="status">
      <RefreshCw size={16} className="spin" />
      {label && <span>{label}</span>}
    </div>
  );
}

export function OfflineBanner({ onRetry }) {
  return (
    <div className="offline-banner" role="alert">
      <WifiOff size={16} />
      <span>Lost contact with the KRAIT server. Check that <code>guardian serve</code> is running.</span>
      {onRetry && <button className="btn-ghost sm" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(error) {
    return { error };
  }
  render() {
    if (this.state.error) {
      return (
        <div className="crash" role="alert">
          <AlertTriangle size={24} />
          <div>
            <p className="crash-title">This view hit an unexpected error.</p>
            <p className="crash-body">{String(this.state.error.message || this.state.error)}</p>
          </div>
          <button className="btn" onClick={() => this.setState({ error: null })}>Try again</button>
        </div>
      );
    }
    return this.props.children;
  }
}
