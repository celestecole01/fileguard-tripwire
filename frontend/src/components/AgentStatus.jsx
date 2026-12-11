import { formatDate } from "../utils.js";
import { StatusBadge } from "./Badge.jsx";
import { Empty } from "./Feedback.jsx";

// Rows come from GET /api/metrics/agent-health.
export default function AgentStatus({ agents }) {
  if (!agents || agents.length === 0) return <Empty>No endpoints registered.</Empty>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase text-slate-400">
          <tr>
            <th className="py-2 pr-4">Host</th>
            <th className="pr-4">OS</th>
            <th className="pr-4">Agent</th>
            <th className="pr-4">Status</th>
            <th className="pr-4">Last heartbeat</th>
            <th className="pr-4">Queue</th>
            <th>Watcher</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {agents.map((a) => (
            <tr key={a.id}>
              <td className="py-2 pr-4 font-medium">{a.hostname}</td>
              <td className="pr-4 text-slate-300">{a.os || "\u2014"}</td>
              <td className="pr-4 text-slate-300">{a.version || "\u2014"}</td>
              <td className="pr-4">
                <StatusBadge status={a.status} />
              </td>
              <td className="pr-4 text-slate-300">{formatDate(a.last_heartbeat)}</td>
              <td className="pr-4">{a.queue_depth}</td>
              <td className={a.watcher_healthy ? "text-green-400" : "text-red-400"}>
                {a.watcher_healthy ? "healthy" : "stopped"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
