import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import { formatDate } from "../utils.js";
import { StatusBadge } from "./Badge.jsx";
import { Empty, ErrorNote, Panel } from "./Feedback.jsx";

// Canaries that have produced events. Untouched canaries are tracked on the endpoint itself, not centrally.
export default function CanaryStatus() {
  const canaries = useApi(() => api.files.list({ canary: true, size: 50, sort: "-last_verified" }), [], 10000);
  const items = (canaries.data && canaries.data.items) || [];
  return (
    <Panel title="Canary tripwires">
      <ErrorNote error={canaries.error} />
      <p className="mb-3 text-xs text-slate-400">
        Decoy files that no legitimate process should touch. This list shows canaries that have reported activity.
        Standard file notifications cannot detect reads, so a canary that is only opened is not reported.
      </p>
      {items.length === 0 ? (
        <Empty>No canary has been triggered.</Empty>
      ) : (
        <ul className="divide-y divide-slate-800 text-sm">
          {items.map((c) => (
            <li key={c.id} className="flex items-center gap-3 py-2">
              <StatusBadge status={c.integrity_state} />
              <span className="truncate font-mono text-xs" title={c.rel_path}>
                {c.rel_path}
              </span>
              <span className="ml-auto shrink-0 text-xs text-slate-400">{formatDate(c.last_verified)}</span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
