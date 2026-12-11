// Single place where the dashboard talks to the backend. Every path matches a route in backend/app/routers.
const BASE = import.meta.env.VITE_API_URL || "";
const TOKEN_KEY = "fg_token";

// The session token lives in sessionStorage: it is cleared when the tab closes and is never sent anywhere but the API.
export const auth = {
  get token() {
    return sessionStorage.getItem(TOKEN_KEY);
  },
  set(token) {
    sessionStorage.setItem(TOKEN_KEY, token);
  },
  clear() {
    sessionStorage.removeItem(TOKEN_KEY);
  },
};

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function describe(detail) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; ");
  }
  return "Request failed";
}

async function request(method, path, { params, body, anonymous = false } = {}) {
  const url = new URL(BASE + path, window.location.origin);
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v));
  });
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (!anonymous && auth.token) headers.Authorization = `Bearer ${auth.token}`;
  let res;
  try {
    res = await fetch(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, "Backend unreachable");
  }
  let payload = null;
  try {
    payload = await res.json();
  } catch {
    payload = null;
  }
  if (!res.ok) {
    if (res.status === 401 && !anonymous) {
      auth.clear();
      window.dispatchEvent(new Event("fg:logout"));
    }
    throw new ApiError(res.status, describe(payload && payload.detail));
  }
  return payload;
}

const get = (path, params) => request("GET", path, { params });
const post = (path, body = {}) => request("POST", path, { body });
const patch = (path, body = {}) => request("PATCH", path, { body });
const put = (path, body = {}) => request("PUT", path, { body });
const id = encodeURIComponent;

export const api = {
  health: () => request("GET", "/api/health", { anonymous: true }),
  login: (username, password) =>
    request("POST", "/api/auth/login", { body: { username, password }, anonymous: true }),
  logout: () => post("/api/auth/logout"),
  me: () => get("/api/auth/me"),
  createUser: (body) => post("/api/auth/users", body),

  agents: {
    list: () => get("/api/agents"),
    get: (agentId) => get(`/api/agents/${id(agentId)}`),
    revoke: (agentId) => post(`/api/agents/${id(agentId)}/revoke`),
    rotate: (agentId) => post(`/api/agents/${id(agentId)}/rotate`),
  },
  alerts: {
    list: (params) => get("/api/alerts", params),
    get: (alertId) => get(`/api/alerts/${id(alertId)}`),
    acknowledge: (alertId) => patch(`/api/alerts/${id(alertId)}/acknowledge`),
  },
  incidents: {
    list: (params) => get("/api/incidents", params),
    get: (incidentId) => get(`/api/incidents/${id(incidentId)}`),
    setStatus: (incidentId, status, resolution = "") =>
      patch(`/api/incidents/${id(incidentId)}/status`, { status, resolution }),
    addNote: (incidentId, text) => post(`/api/incidents/${id(incidentId)}/notes`, { text }),
  },
  events: {
    list: (params) => get("/api/events", params),
  },
  files: {
    list: (params) => get("/api/files", params),
    summary: () => get("/api/files/integrity/summary"),
    scan: (body) => post("/api/files/scan", body),
    verifyBaseline: (body) => post("/api/files/baseline/verify", body),
    approveBaseline: (body) => post("/api/files/baseline/approve", body),
  },
  metrics: {
    summary: () => get("/api/metrics/summary"),
    fileActivity: (hours) => get("/api/metrics/file-activity", { hours }),
    threatDistribution: () => get("/api/metrics/threat-distribution"),
    integrityHistory: (days) => get("/api/metrics/integrity-history", { days }),
    agentHealth: () => get("/api/metrics/agent-health"),
  },
  policies: {
    list: () => get("/api/policies"),
    create: (name, body) => post("/api/policies", { name, body }),
    update: (policyId, name, body) => put(`/api/policies/${id(policyId)}`, { name, body }),
  },
  jobs: {
    list: (params) => get("/api/jobs", params),
  },
};
