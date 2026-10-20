// Thin client for the Driver Guardian API. Same-origin in production; the
// Vite dev server proxies /api to the backend.
async function req(path, options) {
  const resp = await fetch(path, options);
  if (!resp.ok) {
    let detail = resp.statusText;
    try {
      detail = (await resp.json()).detail || detail;
    } catch {
      /* non-JSON error body */
    }
    throw new Error(detail);
  }
  return resp.json();
}

export const api = {
  config: () => req("/api/config"),
  dashboard: () => req("/api/dashboard"),
  benchmarks: () => req("/api/benchmarks"),
  benchmark: (id) => req(`/api/benchmarks/${encodeURIComponent(id)}`),
  jobs: (limit = 50) => req(`/api/jobs?limit=${limit}`),
  job: (id) => req(`/api/jobs/${id}`),
  report: (id) => req(`/api/jobs/${id}/report`),
  events: (id, after = 0) => req(`/api/jobs/${id}/events?after=${after}`),
  scanPath: (path, mode) =>
    req("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, mode }),
    }),
  scanUpload: (file, mode) => {
    const form = new FormData();
    form.append("file", file);
    return req(`/api/scan/upload?mode=${mode}`, { method: "POST", body: form });
  },
};
