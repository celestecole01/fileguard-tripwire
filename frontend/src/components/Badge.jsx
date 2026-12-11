import { SEVERITY_STYLES, STATUS_STYLES } from "../utils.js";

const BASE = "inline-block rounded border px-2 py-0.5 text-xs font-semibold whitespace-nowrap";
const FALLBACK = "bg-slate-800 text-slate-300 border-slate-600";

export function SeverityBadge({ severity }) {
  const s = String(severity || "").toUpperCase();
  return <span className={`${BASE} ${SEVERITY_STYLES[s] || FALLBACK}`}>{s || "\u2014"}</span>;
}

export function StatusBadge({ status }) {
  const s = String(status || "").toUpperCase();
  return <span className={`${BASE} ${STATUS_STYLES[s] || FALLBACK}`}>{s ? s.replaceAll("_", " ") : "\u2014"}</span>;
}
