import { useState } from "react";
import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import { ExplanationView } from "../components/AlertDetails.jsx";
import { SeverityBadge, StatusBadge } from "../components/Badge.jsx";
import { Empty, ErrorNote, Panel } from "../components/Feedback.jsx";
import IncidentTimeline from "../components/IncidentTimeline.jsx";
import Pager from "../components/Pager.jsx";
import { hasRole } from "../roles.js";
import { formatDate } from "../utils.js";

const STATUSES = ["NEW", "INVESTIGATING", "ACKNOWLEDGED", "RESOLVED", "FALSE_POSITIVE"];
const SIZE = 15;
const field = "rounded border border-slate-700 bg-slate-950 px-2 py-1 text-sm";

export default function Incidents({ session }) {
  const analyst = hasRole(session, "analyst");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [page, setPage] = useState(1);
  const [selectedId, setSelectedId] = useState(null);
  const [newStatus, setNewStatus] = useState("INVESTIGATING");
  const [resolution, setResolution] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const list = useApi(() => api.incidents.list({ status, severity, page, size: SIZE, sort: "-start_ts" }), [status, severity, page], 10000);
  const detail = useApi(() => (selectedId ? api.incidents.get(selectedId) : Promise.resolve(null)), [selectedId], 10000);
  const d = detail.data;
  const closing = newStatus === "RESOLVED" || newStatus === "FALSE_POSITIVE";

  async function run(action) {
    setBusy(true);
    setError(null);
    try {
      await action();
      detail.reload();
      list.reload();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  function submitStatus(e) {
    e.preventDefault();
    if (closing && !resolution.trim()) {
      setError(new Error("A resolution note is required to close an incident."));
      return;
    }
    run(async () => {
      await api.incidents.setStatus(selectedId, newStatus, resolution);
      setResolution("");
    });
  }

  function submitNote(e) {
    e.preventDefault();
    if (!note.trim()) return;
    run(async () => {
      await api.incidents.addNote(selectedId, note);
      setNote("");
    });
  }

  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Panel title="Incidents">
        <div className="mb-3 flex gap-2">
          <select
            className={field}
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
            aria-label="Status filter"
          >
            <option value="">Any status</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s.replaceAll("_", " ")}
              </option>
            ))}
          </select>
          <select
            className={field}
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
            aria-label="Severity filter"
          >
            <option value="">Any severity</option>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
        <ErrorNote error={list.error} />
        {list.data && list.data.items.length === 0 && <Empty>No incidents recorded.</Empty>}
        <ul className="divide-y divide-slate-800 text-sm">
          {((list.data && list.data.items) || []).map((i) => (
            <li key={i.id}>
              <button
                type="button"
                onClick={() => setSelectedId(i.id)}
                className={`flex w-full items-center gap-2 py-2 text-left hover:bg-slate-800 ${selectedId === i.id ? "bg-slate-800" : ""}`}
              >
                <SeverityBadge severity={i.severity} />
                <StatusBadge status={i.status} />
                <span className="ml-auto text-xs text-slate-400">{formatDate(i.start_ts)}</span>
              </button>
            </li>
          ))}
        </ul>
        <Pager page={page} size={SIZE} total={list.data && list.data.total} onPage={setPage} />
      </Panel>

      <div className="space-y-4 xl:col-span-2">
        {!selectedId && (
          <Panel title="Incident investigation">
            <Empty>Select an incident to review its evidence.</Empty>
          </Panel>
        )}
        {selectedId && d && (
          <>
            <Panel title="Incident summary">
              <div className="flex flex-wrap items-center gap-3 text-sm">
                <SeverityBadge severity={d.severity} />
                <StatusBadge status={d.status} />
                <span>risk {d.risk_score}/100</span>
                <span className="text-slate-400">{d.affected_file_count} file(s)</span>
                <span className="text-slate-400">
                  {formatDate(d.start_ts)} \u2013 {formatDate(d.end_ts)}
                </span>
              </div>
              <p className="mt-1 break-all text-xs text-slate-500">Incident {d.id}</p>
              {d.resolution && <p className="mt-2 text-sm">Resolution: {d.resolution}</p>}
            </Panel>
            <Panel title="Explanation">
              <ExplanationView explanation={d.latest_explanation} />
            </Panel>
            <Panel title="Evidence timeline">
              <IncidentTimeline events={d.timeline} />
            </Panel>
            <Panel title="Investigation notes">
              <ErrorNote error={error} />
              <ul className="mb-3 space-y-2 text-sm">
                {(d.notes || []).map((n, idx) => (
                  <li key={idx} className="rounded border border-slate-800 bg-slate-950 p-2">
                    <p className="text-xs text-slate-400">
                      {n.by} \u00b7 {formatDate(n.ts)}
                    </p>
                    <p>{n.text}</p>
                  </li>
                ))}
                {(d.notes || []).length === 0 && <li className="text-slate-400">No notes yet.</li>}
              </ul>
              {analyst ? (
                <div className="space-y-3">
                  <form onSubmit={submitNote} className="flex gap-2">
                    <input
                      className={`${field} flex-1`}
                      value={note}
                      onChange={(e) => setNote(e.target.value)}
                      maxLength={4000}
                      placeholder="Add an investigation note"
                      aria-label="Investigation note"
                    />
                    <button type="submit" disabled={busy} className="rounded bg-slate-700 px-3 py-1 text-sm hover:bg-slate-600">
                      Add note
                    </button>
                  </form>
                  <form onSubmit={submitStatus} className="flex flex-wrap items-center gap-2">
                    <select className={field} value={newStatus} onChange={(e) => setNewStatus(e.target.value)} aria-label="New status">
                      {STATUSES.map((s) => (
                        <option key={s} value={s}>
                          {s.replaceAll("_", " ")}
                        </option>
                      ))}
                    </select>
                    {closing && (
                      <input
                        className={`${field} flex-1`}
                        value={resolution}
                        onChange={(e) => setResolution(e.target.value)}
                        maxLength={2000}
                        placeholder="Resolution note (required)"
                        aria-label="Resolution note"
                      />
                    )}
                    <button type="submit" disabled={busy} className="rounded bg-sky-700 px-3 py-1 text-sm hover:bg-sky-600">
                      Update status
                    </button>
                  </form>
                </div>
              ) : (
                <p className="text-xs text-slate-400">Analyst role required to add notes or change status.</p>
              )}
            </Panel>
          </>
        )}
        {selectedId && detail.error && <ErrorNote error={detail.error} />}
      </div>
    </div>
  );
}
