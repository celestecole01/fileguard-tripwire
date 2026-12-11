export const SEVERITY_STYLES = {
  LOW: "bg-sky-900/60 text-sky-200 border-sky-700",
  MEDIUM: "bg-yellow-900/60 text-yellow-200 border-yellow-700",
  HIGH: "bg-orange-900/60 text-orange-200 border-orange-700",
  CRITICAL: "bg-red-900/70 text-red-100 border-red-600",
};

export const SEVERITY_COLORS = { LOW: "#38bdf8", MEDIUM: "#facc15", HIGH: "#fb923c", CRITICAL: "#ef4444" };

export const STATUS_STYLES = {
  ONLINE: "bg-green-900/60 text-green-200 border-green-700",
  OFFLINE: "bg-red-900/60 text-red-200 border-red-700",
  MONITORING_STOPPED: "bg-amber-900/60 text-amber-200 border-amber-700",
  REVOKED: "bg-red-900/60 text-red-200 border-red-700",
  NEVER_SEEN: "bg-slate-800 text-slate-300 border-slate-600",
  NEW: "bg-red-900/60 text-red-200 border-red-700",
  INVESTIGATING: "bg-amber-900/60 text-amber-200 border-amber-700",
  ACKNOWLEDGED: "bg-sky-900/60 text-sky-200 border-sky-700",
  RESOLVED: "bg-green-900/60 text-green-200 border-green-700",
  FALSE_POSITIVE: "bg-slate-800 text-slate-300 border-slate-600",
  TRUSTED: "bg-green-900/60 text-green-200 border-green-700",
  MODIFIED: "bg-amber-900/60 text-amber-200 border-amber-700",
  CREATED: "bg-sky-900/60 text-sky-200 border-sky-700",
  DELETED: "bg-red-900/60 text-red-200 border-red-700",
  RENAMED: "bg-purple-900/60 text-purple-200 border-purple-700",
  VERIFICATION_FAILED: "bg-red-900/60 text-red-200 border-red-700",
};

export const EVENT_COLORS = {
  modified: "#f59e0b",
  created: "#22c55e",
  deleted: "#ef4444",
  renamed: "#a855f7",
  verification_failed: "#64748b",
};

// The backend returns naive UTC datetimes (no zone suffix) and epoch seconds for event times.
export function parseDate(v) {
  if (v === null || v === undefined || v === "") return null;
  if (typeof v === "number") return new Date(v * 1000);
  const s = /(Z|[+-][0-9]{2}:?[0-9]{2})$/.test(v) ? v : v + "Z";
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatDate(v) {
  const d = parseDate(v);
  return d ? d.toLocaleString() : "\u2014";
}

export function formatTime(v) {
  const d = parseDate(v);
  return d ? d.toLocaleTimeString() : "\u2014";
}

export function shortId(id) {
  return id ? String(id).slice(0, 8) : "\u2014";
}
