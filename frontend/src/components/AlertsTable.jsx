import { formatDate } from "../utils.js";
import { SeverityBadge } from "./Badge.jsx";
import { Empty } from "./Feedback.jsx";

const COLUMNS = [
  { key: "severity", label: "Severity", sortable: true },
  { key: "category", label: "Category", sortable: true },
  { key: "risk_score", label: "Risk", sortable: true },
  { key: "files", label: "Files" },
  { key: "ts", label: "Time", sortable: true },
  { key: "ack", label: "State" },
];

export default function AlertsTable({ alerts, selectedId, onSelect, sort, onSort }) {
  if (!alerts || alerts.length === 0) return <Empty>No alerts match the current filters.</Empty>;
  const ariaSort = (key) => (sort === key ? "ascending" : sort === `-${key}` ? "descending" : "none");
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase text-slate-400">
          <tr>
            {COLUMNS.map((c) => (
              <th key={c.key} className="py-2 pr-4" aria-sort={c.sortable ? ariaSort(c.key) : undefined}>
                {c.sortable ? (
                  <button type="button" className="uppercase hover:text-white" onClick={() => onSort(c.key)}>
                    {c.label}
                  </button>
                ) : (
                  c.label
                )}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {alerts.map((a) => (
            <tr
              key={a.id}
              tabIndex={0}
              onClick={() => onSelect(a)}
              onKeyDown={(e) => e.key === "Enter" && onSelect(a)}
              className={`cursor-pointer hover:bg-slate-800 ${selectedId === a.id ? "bg-slate-800" : ""}`}
            >
              <td className="py-2 pr-4">
                <SeverityBadge severity={a.severity} />
              </td>
              <td className="pr-4">{a.category.replaceAll("_", " ")}</td>
              <td className="pr-4">{a.risk_score}</td>
              <td className="pr-4">{a.affected_file_count}</td>
              <td className="pr-4 text-slate-300">{formatDate(a.ts)}</td>
              <td className={a.acknowledged ? "text-slate-400" : "text-orange-300"}>
                {a.acknowledged ? `acknowledged by ${a.acknowledged_by}` : "open"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
