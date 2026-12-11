import { formatDate } from "../utils.js";
import { StatusBadge } from "./Badge.jsx";
import { Empty } from "./Feedback.jsx";

const short = (h) => (h ? h.slice(0, 10) : null);

// Chronological evidence for one incident (file events from GET /api/incidents/{id}).
export default function IncidentTimeline({ events }) {
  if (!events || events.length === 0) return <Empty>No file events attached to this incident.</Empty>;
  return (
    <ol className="space-y-2 border-l border-slate-700 pl-4 text-sm">
      {events.map((e) => (
        <li key={e.id} className="relative">
          <span className="absolute -left-[21px] top-1.5 h-2 w-2 rounded-full bg-slate-500" aria-hidden />
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-slate-400">{formatDate(e.ts)}</span>
            <StatusBadge status={e.category} />
            <span className="break-all font-mono text-xs">
              {e.path}
              {e.new_path ? ` \u2192 ${e.new_path}` : ""}
            </span>
          </div>
          {(e.old_hash || e.new_hash || e.new_entropy !== null) && (
            <p className="mt-0.5 font-mono text-xs text-slate-500">
              {short(e.old_hash) && `hash ${short(e.old_hash)} \u2192 ${short(e.new_hash) || "none"}`}
              {e.new_entropy !== null && e.new_entropy !== undefined && (
                <span>
                  {" "}
                  entropy {e.old_entropy !== null && e.old_entropy !== undefined ? `${e.old_entropy} \u2192 ` : ""}
                  {e.new_entropy}
                </span>
              )}
            </p>
          )}
        </li>
      ))}
    </ol>
  );
}
