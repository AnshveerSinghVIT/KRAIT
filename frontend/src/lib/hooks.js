import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api.js";

// Poll a loader on an interval while `active`, exposing data/error/offline and
// never overlapping requests. Errors do not wipe the last good data.
export function usePoll(loader, { interval = 0, active = true, deps = [] } = {}) {
  const [state, setState] = useState({ data: null, error: null, loading: true, offline: false });
  const saved = useRef(loader);
  saved.current = loader;

  useEffect(() => {
    if (!active) return undefined;
    let alive = true;
    const ctrl = new AbortController();
    let timer;
    const run = async () => {
      try {
        const data = await saved.current({ signal: ctrl.signal });
        if (!alive) return;
        setState({ data, error: null, loading: false, offline: false });
      } catch (err) {
        if (!alive || ctrl.signal.aborted) return;
        setState((s) => ({ ...s, error: err, loading: false, offline: err instanceof ApiError && err.offline }));
      } finally {
        if (alive && interval) timer = setTimeout(run, interval);
      }
    };
    run();
    return () => { alive = false; ctrl.abort(); clearTimeout(timer); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, interval, ...deps]);

  return state;
}

// Drives one job: polls status + incremental events, loads the report when done.
export function useJob(jobId) {
  const [job, setJob] = useState(null);
  const [events, setEvents] = useState([]);
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const after = useRef(0);

  useEffect(() => {
    setJob(null); setEvents([]); setReport(null); setError(null); after.current = 0;
    if (!jobId) return undefined;
    let alive = true;
    const ctrl = new AbortController();
    let timer;
    const tick = async () => {
      try {
        const j = await api.job(jobId, { signal: ctrl.signal });
        if (!alive) return;
        setJob(j);
        const ev = await api.events(jobId, after.current, { signal: ctrl.signal });
        if (!alive) return;
        if (ev.events.length) { after.current = ev.last_id; setEvents((p) => [...p, ...ev.events]); }
        if (j.status === "completed") {
          setReport(await api.report(jobId, { signal: ctrl.signal }));
          return;
        }
        if (j.status === "failed") return;
        timer = setTimeout(tick, 900);
      } catch (err) {
        if (!alive || ctrl.signal.aborted) return;
        setError(err);
        // A missing job will not appear later; anything else (offline, busy
        // server) is worth retrying.
        if (err?.status !== 404) timer = setTimeout(tick, 2500);
      }
    };
    tick();
    return () => { alive = false; ctrl.abort(); clearTimeout(timer); };
  }, [jobId]);

  const reload = useCallback(() => { after.current = 0; setEvents([]); }, []);
  return { job, events, report, error, reload };
}
