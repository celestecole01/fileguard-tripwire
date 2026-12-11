import { formatDate } from "../utils.js";

function Card({ label, value, tone = "text-slate-100", hint }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <p className="text-xs uppercase tracking-wide text-slate-400">{label}</p>
      <p className={`mt-1 text-2xl font-bold ${tone}`}>{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

// Renders only what the backend reports. While data is missing every card shows a dash, never an invented number.
export default function StatsCards({ summary }) {
  const s = summary || {};
  const v = (x) => (x === undefined || x === null ? "\u2014" : x);
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
      <Card label="Endpoints online" value={summary ? `${s.agents_online} / ${s.agents_total}` : "\u2014"} />
      <Card label="Protected files" value={v(s.protected_files)} />
      <Card label="Protected directories" value={v(s.protected_directories)} />
      <Card label="Active incidents" value={v(s.active_incidents)} tone={s.active_incidents ? "text-orange-400" : undefined} />
      <Card
        label="High / critical alerts"
        value={v(s.high_critical_alerts)}
        tone={s.high_critical_alerts ? "text-red-400" : undefined}
        hint="unacknowledged"
      />
      <Card label="Canary alerts" value={v(s.canary_alerts)} tone={s.canary_alerts ? "text-red-400" : undefined} />
      <Card
        label="Modified files"
        value={summary ? (s.file_states && s.file_states.MODIFIED) || 0 : "\u2014"}
        hint="not yet approved"
      />
      <Card label="Latest verification" value={summary ? formatDate(s.latest_verification) : "\u2014"} />
    </div>
  );
}
