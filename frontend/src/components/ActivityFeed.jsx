import { formatTime, shortId } from "../utils.js";
import { StatusBadge } from "./Badge.jsx";
import { Empty } from "./Feedback.jsx";

// Live feed of the most recent stored file events (polled by the Dashboard; not a push stream).
export default function ActivityFeed({ events }) {
  if (!events || events.length === 0) return <Empty>No file events recorded yet.</Empty>;
  return (
    <ul className="divide-y divide-slate-800 text-sm">
      {events.map((e) => (
        <li key={e.id} className="flex items-center gap-3 py-2">
          <span className="w-20 shrink-0 text-xs text-slate-400">{formatTime(e.ts)}</span>
          <StatusBadge status={e.category} />
          <span className="truncate font-mono text-xs" title={e.path}>
            {e.path}
            {e.new_path ? ` \u2192 ${e.new_path}` : ""}
          </span>
          <span className="ml-auto shrink-0 text-xs text-slate-500">agent {shortId(e.agent_id)}</span>
        </li>
      ))}
    </ul>
  );
}
