import { useState } from "react";
import { AnimatePresence, MotionConfig, motion } from "motion/react";
import { ScanLine, History as HistoryIcon, Gauge, Settings2, Compass } from "lucide-react";
import { api } from "./api.js";
import { usePoll } from "./lib/hooks.js";
import { href, useRoute } from "./lib/router.js";
import { DEPTHS } from "./lib/knowledge.js";
import { Logo } from "./components/Logo.jsx";
import { Ambient } from "./components/fx.jsx";
import { Empty, ErrorBoundary, OfflineBanner } from "./components/primitives.jsx";
import Scan from "./pages/Scan.jsx";
import JobView from "./pages/JobView.jsx";
import History from "./pages/History.jsx";
import Benchmarks from "./pages/Benchmarks.jsx";
import System from "./pages/System.jsx";

const NAV = [
  { page: "scan", label: "Scan", icon: ScanLine, match: ["scan", "job"] },
  { page: "history", label: "History", icon: HistoryIcon, match: ["history"] },
  { page: "benchmarks", label: "Accuracy", icon: Gauge, match: ["benchmarks"] },
  { page: "system", label: "System", icon: Settings2, match: ["system"] },
];

function TopBar({ route }) {
  return (
    <header className="topbar">
      <a href="#/" className="brand" aria-label="KRAIT home"><Logo size={28} animate /></a>
      <nav className="nav" aria-label="Main">
        {NAV.map(({ page, label, icon: Icon, match }) => {
          const on = match.includes(route.page);
          return (
            <a key={page} href={href({ page })} className={`nav-item${on ? " on" : ""}`}
              aria-current={on ? "page" : undefined} aria-label={label} title={label}>
              {on && <motion.span layoutId="nav-pill" className="nav-pill"
                transition={{ type: "spring", stiffness: 420, damping: 36 }} />}
              <Icon size={16} strokeWidth={1.8} /><span>{label}</span>
            </a>
          );
        })}
      </nav>
      <span className="topbar-spacer" />
    </header>
  );
}

function Page({ route, config, onDepth }) {
  switch (route.page) {
    case "scan": return <Scan config={config} onDepth={onDepth} />;
    case "job": return <JobView jobId={route.job} driverId={route.driver} />;
    case "history": return <History />;
    case "benchmarks": return <Benchmarks benchmarkId={route.benchmark} />;
    case "system": return <System />;
    default:
      return <div className="page"><Empty icon={Compass} title="Page not found"><a href="#/">Go to Scan</a></Empty></div>;
  }
}

export default function App() {
  const route = useRoute();
  const health = usePoll((o) => api.health(o), { interval: 8000 });
  const { data: config } = usePoll((o) => api.config(o), { interval: 30000 });
  const [tint, setTint] = useState(DEPTHS[1]);
  // Key the transition on the page (not the driver) so opening a driver does
  // not re-animate the whole results view.
  const key = route.page === "job" ? `job-${route.job}` : route.page;

  return (
    <MotionConfig reducedMotion="user">
      <Ambient tint={route.page === "scan" ? tint : null} />
      <div className="app">
        <TopBar route={route} />
        {health.offline && <OfflineBanner />}
        <main className="content">
          <AnimatePresence mode="wait">
            <motion.div key={key} className="page-wrap"
              initial={{ opacity: 0, y: 10, filter: "blur(4px)" }}
              animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
              exit={{ opacity: 0, y: -6, filter: "blur(4px)" }}
              transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}>
              <ErrorBoundary key={key}>
                <Page route={route} config={config} onDepth={setTint} />
              </ErrorBoundary>
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
    </MotionConfig>
  );
}
