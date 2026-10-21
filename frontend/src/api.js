// KRAIT API client.
//
// Every call resolves to data or throws an ApiError with a human-readable
// message, so pages never have to interpret raw fetch failures. Reads retry
// briefly on network errors and 5xx; writes never retry (a duplicate scan is
// worse than a visible error).

export class ApiError extends Error {
  constructor(message, { status = 0, offline = false } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.offline = offline;
  }
}

const DEFAULT_TIMEOUT_MS = 20000;

async function detailOf(resp) {
  try {
    const body = await resp.json();
    if (typeof body.detail === "string") return body.detail;
    if (Array.isArray(body.detail)) return body.detail.map((d) => d.msg).join("; ");
  } catch {
    /* non-JSON error body */
  }
  return resp.statusText || `HTTP ${resp.status}`;
}

async function request(path, { method = "GET", body, headers, timeout = DEFAULT_TIMEOUT_MS, signal } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new DOMException("timeout", "TimeoutError")), timeout);
  const onAbort = () => ctrl.abort(signal.reason);
  signal?.addEventListener("abort", onAbort);
  try {
    const resp = await fetch(path, { method, body, headers, signal: ctrl.signal });
    if (!resp.ok) throw new ApiError(await detailOf(resp), { status: resp.status });
    return await resp.json();
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (signal?.aborted) throw err; // caller cancelled; let it propagate unchanged
    if (err?.name === "TimeoutError" || ctrl.signal.reason?.name === "TimeoutError") {
      throw new ApiError("The server took too long to respond.", { offline: true });
    }
    throw new ApiError("Cannot reach the KRAIT server. Is `guardian serve` running?", { offline: true });
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
}

async function get(path, opts = {}, attempts = 3) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      return await request(path, opts);
    } catch (err) {
      last = err;
      const retryable = err instanceof ApiError && (err.offline || err.status >= 500);
      if (!retryable || opts.signal?.aborted || i === attempts - 1) break;
      await new Promise((r) => setTimeout(r, 400 * 2 ** i));
    }
  }
  throw last;
}

// Upload with real progress (fetch cannot report upload progress).
function upload(file, { mode, ai, onProgress, signal }) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const qs = new URLSearchParams({ mode, ai: ai ? "true" : "false" });
    xhr.open("POST", `/api/scan/upload?${qs}`);
    xhr.responseType = "json";
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress?.(e.loaded / e.total);
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300 && xhr.response?.job_id) return resolve(xhr.response);
      const d = xhr.response?.detail;
      reject(new ApiError(typeof d === "string" ? d : `Upload failed (HTTP ${xhr.status}).`, { status: xhr.status }));
    };
    xhr.onerror = () => reject(new ApiError("Upload failed: the server could not be reached.", { offline: true }));
    xhr.ontimeout = () => reject(new ApiError("Upload timed out.", { offline: true }));
    xhr.timeout = 10 * 60 * 1000;
    signal?.addEventListener("abort", () => xhr.abort());
    xhr.onabort = () => reject(new DOMException("Upload cancelled", "AbortError"));
    const form = new FormData();
    form.append("file", file);
    xhr.send(form);
  });
}

export const api = {
  health: (o) => get("/api/health", o, 1),
  config: (o) => get("/api/config", o),
  jobs: (limit = 100, o) => get(`/api/jobs?limit=${limit}`, o),
  job: (id, o) => get(`/api/jobs/${encodeURIComponent(id)}`, o),
  events: (id, after = 0, o) => get(`/api/jobs/${encodeURIComponent(id)}/events?after=${after}`, o),
  report: (id, o) => get(`/api/jobs/${encodeURIComponent(id)}/report`, { timeout: 60000, ...o }),
  reportMarkdownUrl: (id) => `/api/jobs/${encodeURIComponent(id)}/report.md`,
  benchmarks: (o) => get("/api/benchmarks", o),
  benchmark: (id, o) => get(`/api/benchmarks/${encodeURIComponent(id)}`, o),
  scanPath: (path, mode, ai) =>
    request("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, mode, ai }),
    }),
  scanUpload: upload,
};
