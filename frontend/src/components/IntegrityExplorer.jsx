import { useState } from "react";
import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import { formatDate } from "../utils.js";
import { StatusBadge } from "./Badge.jsx";
import { Empty, ErrorNote, Panel } from "./Feedback.jsx";
import Pager from "./Pager.jsx";

const STATES = ["", "TRUSTED", "MODIFIED", "CREATED", "DELETED", "RENAMED", "VERIFICATION_FAILED"];
const SORTS = [
  { value: "-last_verified", label: "Newest verification" },
  { value: "last_verified", label: "Oldest verification" },
  { value: "rel_path", label: "Path A-Z" },
  { value: "integrity_state", label: "State" },
];
const SIZE = 25;
const field = "rounded border border-slate-700 bg-slate-950 px-2 py-1 text-sm";
const short = (h) => (h ? h.slice(0, 12) : "\u2014");

// Browse integrity records reported by endpoints (GET /api/files). Only files that produced events are stored centrally.
export default function IntegrityExplorer({ agents }) {
  const [state, setState] = useState("");
  const [agentId, setAgentId] = useState("");
  const [canary, setCanary] = useState("");
  const [query, setQuery] = useState("");
  const [applied, setApplied] = useState("");
  const [sort, setSort] = useState("-last_verified");
  const [page, setPage] = useState(1);

  const files = useApi(
    () => api.files.list({ state, agent_id: agentId, canary, q: applied, page, size: SIZE, sort }),
    [state, agentId, canary, applied, page, sort],
    15000
  );
  const summary = useApi(() => api.files.summary(), [], 15000);
  const hosts = Object.fromEntries((agents || []).map((a) => [a.id, a.hostname]));
  const change = (setter) => (e) => {
    setter(e.target.value);
    setPage(1);
  };
  const items = (files.data && files.data.items) || [];

  return (
    <Panel title="File integrity explorer">
      <div className="mb-3 flex flex-wrap gap-2 text-xs">
        {Object.entries(summary.data || {}).map(([name, count]) => (
          <button
            key={name}
            type="button"
            onClick={() => {
              setState(name);
              setPage(1);
            }}
            className="flex items-center gap-1 rounded bg-slate-800 px-2 py-1 hover:bg-slate-700"
          >
            <StatusBadge status={name} /> {count}
          </button>
        ))}
      </div>

      <form
        className="mb-3 flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setApplied(query);
          setPage(1);
        }}
      >
        <label className="text-xs">
          State
          <select className={`${field} ml-1`} value={state} onChange={change(setState)}>
            {STATES.map((s) => (
              <option key={s} value={s}>
                {s || "All"}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs">
          Endpoint
          <select className={`${field} ml-1`} value={agentId} onChange={change(setAgentId)}>
            <option value="">All</option>
            {(agents || []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs">
          Canary
          <select className={`${field} ml-1`} value={canary} onChange={change(setCanary)}>
            <option value="">All</option>
            <option value="true">Canary only</option>
            <option value="false">Non-canary</option>
          </select>
        </label>
        <label className="text-xs">
          Sort
          <select className={`${field} ml-1`} value={sort} onChange={change(setSort)}>
            {SORTS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
        </label>
        <input
          className={field}
          placeholder="Search path"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          maxLength={200}
          aria-label="Search path"
        />
        <button type="submit" className="rounded bg-slate-700 px-3 py-1 text-sm hover:bg-slate-600">
          Search
        </button>
      </form>

      <ErrorNote error={files.error} />
      {items.length === 0 ? (
        <Empty>No integrity records match. Records appear once an endpoint reports a change.</Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Path</th>
                <th className="pr-4">State</th>
                <th className="pr-4">Current SHA-256</th>
                <th className="pr-4">Baseline SHA-256</th>
                <th className="pr-4">Endpoint</th>
                <th>Last verified</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {items.map((f) => (
                <tr key={f.id}>
                  <td className="max-w-xs truncate py-2 pr-4 font-mono text-xs" title={f.rel_path}>
                    {f.rel_path}
                    {f.canary && <span className="ml-2 rounded bg-amber-900/60 px-1 text-amber-200">canary</span>}
                  </td>
                  <td className="pr-4">
                    <StatusBadge status={f.integrity_state} />
                  </td>
                  <td className="pr-4 font-mono text-xs">{short(f.sha256)}</td>
                  <td className="pr-4 font-mono text-xs">{short(f.baseline_hash)}</td>
                  <td className="pr-4">{hosts[f.agent_id] || f.agent_id.slice(0, 8)}</td>
                  <td className="text-slate-300">{formatDate(f.last_verified)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pager page={page} size={SIZE} total={files.data && files.data.total} onPage={setPage} />
    </Panel>
  );
}
