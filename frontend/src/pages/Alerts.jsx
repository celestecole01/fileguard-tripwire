import { useState } from "react";
import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import AlertDetails from "../components/AlertDetails.jsx";
import AlertsTable from "../components/AlertsTable.jsx";
import { ErrorNote, Panel } from "../components/Feedback.jsx";
import Pager from "../components/Pager.jsx";

const SIZE = 20;
const field = "rounded border border-slate-700 bg-slate-950 px-2 py-1 text-sm";

export default function Alerts({ session }) {
  const [severity, setSeverity] = useState("");
  const [acknowledged, setAcknowledged] = useState("");
  const [query, setQuery] = useState("");
  const [applied, setApplied] = useState("");
  const [sort, setSort] = useState("-ts");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(null);

  const alerts = useApi(
    () => api.alerts.list({ severity, acknowledged, q: applied, sort, page, size: SIZE }),
    [severity, acknowledged, applied, sort, page],
    10000
  );

  const change = (setter) => (e) => {
    setter(e.target.value);
    setPage(1);
  };
  const toggleSort = (key) => setSort((cur) => (cur === `-${key}` ? key : `-${key}`));
  const onChanged = (updated) => {
    setSelected(updated);
    alerts.reload();
  };

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Panel title="Alerts">
        <form
          className="mb-3 flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setApplied(query);
            setPage(1);
          }}
        >
          <label className="text-xs">
            Severity
            <select className={`${field} ml-1`} value={severity} onChange={change(setSeverity)}>
              <option value="">All</option>
              {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs">
            State
            <select className={`${field} ml-1`} value={acknowledged} onChange={change(setAcknowledged)}>
              <option value="">All</option>
              <option value="false">Open</option>
              <option value="true">Acknowledged</option>
            </select>
          </label>
          <input
            className={field}
            placeholder="Category or incident"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            maxLength={100}
            aria-label="Search alerts"
          />
          <button type="submit" className="rounded bg-slate-700 px-3 py-1 text-sm hover:bg-slate-600">
            Search
          </button>
        </form>
        <ErrorNote error={alerts.error} />
        <AlertsTable
          alerts={alerts.data && alerts.data.items}
          selectedId={selected && selected.id}
          onSelect={setSelected}
          sort={sort}
          onSort={toggleSort}
        />
        <Pager page={page} size={SIZE} total={alerts.data && alerts.data.total} onPage={setPage} />
      </Panel>
      <AlertDetails alert={selected} session={session} onChanged={onChanged} />
    </div>
  );
}
