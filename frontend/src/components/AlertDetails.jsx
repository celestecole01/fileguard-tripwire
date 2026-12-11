import { useState } from "react";
import { api } from "../api/client.js";
import { hasRole } from "../roles.js";
import { formatDate } from "../utils.js";
import { SeverityBadge } from "./Badge.jsx";
import { Empty, ErrorNote, Panel } from "./Feedback.jsx";

// Renders the agent's explanation object (agent/fileguard/detection/explainer.py). React escapes all text.
export function ExplanationView({ explanation }) {
  if (!explanation) return <Empty>No explanation recorded.</Empty>;
  const e = explanation;
  const indicators = e.indicators || [];
  const why = e.why_suspicious || [];
  return (
    <div className="space-y-3 text-sm">
      {e.what_happened && <p>{e.what_happened}</p>}
      {e.when && (
        <p className="text-xs text-slate-400">
          First event {formatDate(e.when.first)} \u00b7 last event {formatDate(e.when.last)}
        </p>
      )}
      {indicators.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-slate-400">Evidence against thresholds</h4>
          <ul className="space-y-2">
            {indicators.map((ind, i) => (
              <li key={ind.name} className="rounded border border-slate-800 bg-slate-950 p-2">
                <p className="font-medium">
                  {ind.name.replaceAll("_", " ")}{" "}
                  <span className="text-xs text-slate-400">
                    observed {String(ind.observed)} \u00b7 threshold {String(ind.threshold)}
                  </span>
                </p>
                {ind.detail && <p className="text-xs text-slate-300">{ind.detail}</p>}
                {why[i] && <p className="text-xs text-slate-400">{why[i]}</p>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {e.severity_calculation && <p className="text-xs text-slate-300">{e.severity_calculation}</p>}
      {(e.files_involved || []).length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-slate-400">Files involved</h4>
          <ul className="max-h-40 overflow-y-auto font-mono text-xs">
            {e.files_involved.map((f) => (
              <li key={f} className="truncate" title={f}>
                {f}
              </li>
            ))}
          </ul>
        </div>
      )}
      {(e.investigate || []).length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-slate-400">Suggested investigation</h4>
          <ul className="list-disc space-y-1 pl-5">
            {e.investigate.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
        </div>
      )}
      {e.caveat && <p className="text-xs italic text-slate-400">{e.caveat}</p>}
      {e.policy_version !== undefined && <p className="text-xs text-slate-500">Policy version {e.policy_version}</p>}
    </div>
  );
}

export default function AlertDetails({ alert, session, onChanged }) {
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  if (!alert) {
    return (
      <Panel title="Alert details">
        <Empty>Select an alert to see its explanation and evidence.</Empty>
      </Panel>
    );
  }

  async function acknowledge() {
    setBusy(true);
    setError(null);
    try {
      onChanged(await api.alerts.acknowledge(alert.id));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel
      title="Alert details"
      actions={
        hasRole(session, "analyst") && !alert.acknowledged ? (
          <button
            type="button"
            onClick={acknowledge}
            disabled={busy}
            className="rounded bg-sky-700 px-3 py-1 text-xs hover:bg-sky-600 disabled:opacity-50"
          >
            Acknowledge
          </button>
        ) : null
      }
    >
      <div className="mb-3 flex flex-wrap items-center gap-3 text-sm">
        <SeverityBadge severity={alert.severity} />
        <span className="font-medium">{alert.category.replaceAll("_", " ")}</span>
        <span className="text-slate-400">risk {alert.risk_score}/100</span>
        <span className="text-slate-400">{formatDate(alert.ts)}</span>
      </div>
      <p className="mb-3 text-xs text-slate-500">
        Incident {alert.incident_id}
        {alert.acknowledged && ` \u00b7 acknowledged by ${alert.acknowledged_by}`}
      </p>
      <ErrorNote error={error} />
      <ExplanationView explanation={alert.explanation} />
    </Panel>
  );
}
