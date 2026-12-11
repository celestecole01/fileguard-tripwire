import { useState } from "react";
import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import { hasRole } from "../roles.js";
import { formatDate } from "../utils.js";
import { Empty, ErrorNote, Panel } from "./Feedback.jsx";

const field = "w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-sm";

// Records administrator requests (scan, baseline verification, baseline approval). The backend stores and audits
// the request; endpoints do not execute remote jobs, so the actual action is still taken with the agent CLI.
export default function MonitoringControls({ session, agents }) {
  const admin = hasRole(session, "admin");
  const [agentId, setAgentId] = useState("");
  const [paths, setPaths] = useState("");
  const [reason, setReason] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const jobs = useApi(() => api.jobs.list({ size: 5 }), [], 10000);

  async function submit(kind) {
    if (
      kind === "approve" &&
      !window.confirm(
        "Record a baseline approval request for audit only? This does not change the trusted baseline. Review the changes before approving them locally."
      )
    ) {
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    const body = {
      agent_id: agentId || null,
      paths: paths.split("\n").map((p) => p.trim()).filter(Boolean),
      reason,
    };
    const call = { scan: api.files.scan, verify: api.files.verifyBaseline, approve: api.files.approveBaseline }[kind];
    try {
      setResult(await call(body));
      jobs.reload();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  const btn = "rounded bg-slate-700 px-3 py-1 text-sm hover:bg-slate-600 disabled:opacity-40";
  return (
    <Panel title="Monitoring requests (record only)">
      <p className="mb-3 text-sm text-slate-300">
        The dashboard records these requests for audit only. It does not run scans, verify manifests, or change trusted
        baselines on endpoints. To perform an action, use the FileGuard CLI on the endpoint.
      </p>
      {!admin && <p className="mb-3 text-sm text-slate-400">Administrator role required to record requests.</p>}
      <div className="grid gap-3 md:grid-cols-2">
        <label className="text-xs">
          Endpoint
          <select className={field} value={agentId} onChange={(e) => setAgentId(e.target.value)} disabled={!admin}>
            <option value="">All endpoints</option>
            {(agents || []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs">
          Reason (required for approval)
          <input className={field} value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} disabled={!admin} />
        </label>
        <label className="text-xs md:col-span-2">
          Relative paths (one per line, optional)
          <textarea className={field} rows={2} value={paths} onChange={(e) => setPaths(e.target.value)} disabled={!admin} />
        </label>
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" className={btn} disabled={!admin || busy} onClick={() => submit("scan")}>
          Record scan request
        </button>
        <button type="button" className={btn} disabled={!admin || busy} onClick={() => submit("verify")}>
          Record baseline verification request
        </button>
        <button type="button" className={btn} disabled={!admin || busy || !reason.trim()} onClick={() => submit("approve")}>
          Record baseline approval request
        </button>
      </div>
      <div className="mt-3 space-y-2">
        <ErrorNote error={error} />
        {result && (
          <p className="rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm">
            Request #{result.job_id} recorded for audit. No endpoint action was performed.
          </p>
        )}
      </div>
      <h3 className="mb-1 mt-4 text-xs font-semibold uppercase text-slate-400">Recent recorded requests</h3>
      {jobs.data && jobs.data.items.length === 0 ? (
        <Empty>No requests recorded.</Empty>
      ) : (
        <ul className="divide-y divide-slate-800 text-sm">
          {((jobs.data && jobs.data.items) || []).map((j) => (
            <li key={j.id} className="flex items-center gap-3 py-1">
              <span className="w-10 text-slate-400">#{j.id}</span>
              <span>{j.job_type.replaceAll("_", " ")}</span>
              <span className="ml-auto text-xs text-slate-400">
                {j.requested_by} \u00b7 {formatDate(j.created)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
