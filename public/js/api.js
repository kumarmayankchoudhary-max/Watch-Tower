// Talks to /api/alerts and keeps the current data set. Views read `store`; they never call fetch.

export class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.status = status;
    this.data = data || null;
  }
}

function friendly(status) {
  if (status === 413) return "That is more data than this server accepts in one request. Try fewer or smaller files.";
  if (status === 404) return "The analysis service was not found at /api/alerts.";
  return `The server answered with status ${status}.`;
}

async function request(body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  let res;
  try {
    res = await fetch("/api/alerts", options);
  } catch (err) {
    throw new ApiError("Could not reach the server. If you started it with python run.py, check that it is still running.", 0);
  }
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch (err) { /* not JSON, handled below */ }
  if (!res.ok) throw new ApiError((data && data.error) || friendly(res.status), res.status, data);
  if (!data) throw new ApiError("The server replied with something that is not JSON.", res.status);
  return data;
}

// source: {kind: "default"} | {kind: "demo", seed, hours} | {kind: "files", files: {name: text}}
function analyze(source, overrides) {
  const config = Object.keys(overrides).length ? { config: overrides } : {};
  if (source.kind === "files") return request({ files: source.files, ...config });
  if (source.kind === "demo") return request({ demo: { seed: source.seed, hours: source.hours }, ...config });
  return Object.keys(config).length ? request(config) : request();
}

export const store = { result: null, source: { kind: "default" }, overrides: {}, loading: false, error: null };
const listeners = new Set();
export const subscribe = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };
const notify = () => listeners.forEach((fn) => fn());

/** Run an analysis. Resolves to null on success or the ApiError. Keeps the old result on failure. */
export async function runAnalysis(source, overrides = {}) {
  store.loading = true;
  notify();
  try {
    store.result = await analyze(source, overrides);
    store.source = source;
    store.overrides = overrides;
    store.error = null;
  } catch (err) {
    store.error = err instanceof ApiError ? err : new ApiError(String(err.message || err), 0);
  } finally {
    store.loading = false;
    notify();
  }
  return store.error;
}
