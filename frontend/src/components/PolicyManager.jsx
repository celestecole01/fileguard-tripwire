import { useState } from "react";
import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import { hasRole } from "../roles.js";
import { formatDate } from "../utils.js";
import { Empty, ErrorNote, Panel } from "./Feedback.jsx";

// Starting point for a new policy; the backend validates every field before storing anything.
const TEMPLATE = {
  roots: [{ path: "/srv/lab-data", recursive: true }],
  detection: { window_seconds: 30, mass_modify_files: 10, mass_rename_files: 8, mass_delete_files: 5 },
  risk: {
    severity: { low: 0, medium: 30, high: 60, critical: 85 },
    weights: { unauthorized_modification: 15, mass_modification: 25, mass_rename: 30, mass_deletion: 35 },
  },
};
const pretty = (o) => JSON.stringify(o, null, 2);
const field = "w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-sm";

export default function PolicyManager({ session }) {
  const admin = hasRole(session, "admin");
  const list = useApi(() => api.policies.list(), []);
  const [selected, setSelected] = useState(null);
  const [name, setName] = useState("");
  const [text, setText] = useState(pretty(TEMPLATE));
  const [error, setError] = useState(null);
  const [ok, setOk] = useState("");

  function edit(p) {
    setSelected(p);
    setName(p.name);
    setText(pretty(p.body));
    setError(null);
    setOk("");
  }

  function fresh() {
    setSelected(null);
    setName("");
    setText(pretty(TEMPLATE));
    setError(null);
    setOk("");
  }

  async function save() {
    setError(null);
    setOk("");
    let body;
    try {
      body = JSON.parse(text);
    } catch (e) {
      setError(new Error(`Invalid JSON: ${e.message}`));
      return;
    }
    try {
      const saved = selected ? await api.policies.update(selected.id, name, body) : await api.policies.create(name, body);
      setSelected(saved);
      setOk(`Saved "${saved.name}" as version ${saved.version}.`);
      list.reload();
    } catch (e) {
      setError(e);
    }
  }

  const items = list.data || [];
  return (
    <Panel
      title="Detection policies"
      actions={
        admin && (
          <button type="button" onClick={fresh} className="text-xs text-sky-400 hover:underline">
            New policy
          </button>
        )
      }
    >
      <p className="mb-3 text-xs text-slate-400">
        Policies stored here are validated, versioned and audited. Endpoints currently read their own local YAML policy and
        do not pull this one automatically.
      </p>
      <ErrorNote error={list.error} />
      {items.length === 0 ? (
        <Empty>No policies stored.</Empty>
      ) : (
        <ul className="mb-3 divide-y divide-slate-800 text-sm">
          {items.map((p) => (
            <li key={p.id} className="flex items-center gap-3 py-1">
              <button type="button" onClick={() => edit(p)} className="font-medium text-sky-400 hover:underline">
                {p.name}
              </button>
              <span className="text-xs text-slate-400">v{p.version}</span>
              <span className="ml-auto text-xs text-slate-500">{formatDate(p.updated)}</span>
            </li>
          ))}
        </ul>
      )}
      <div className="space-y-2">
        <label className="block text-xs">
          Name
          <input className={field} value={name} onChange={(e) => setName(e.target.value)} maxLength={128} disabled={!admin} />
        </label>
        <label className="block text-xs">
          Policy (JSON)
          <textarea
            className={`${field} font-mono`}
            rows={16}
            value={text}
            onChange={(e) => setText(e.target.value)}
            spellCheck={false}
            disabled={!admin}
          />
        </label>
        <ErrorNote error={error} />
        {ok && <p className="text-sm text-green-400">{ok}</p>}
        <button
          type="button"
          onClick={save}
          disabled={!admin || !name.trim()}
          className="rounded bg-sky-700 px-3 py-1 text-sm hover:bg-sky-600 disabled:opacity-40"
        >
          {selected ? "Save new version" : "Create policy"}
        </button>
        {!admin && <p className="text-xs text-slate-400">Administrator role required to change policies.</p>}
      </div>
    </Panel>
  );
}
