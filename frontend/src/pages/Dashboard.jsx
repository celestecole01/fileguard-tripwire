import { useState } from "react";
import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import ActivityChart, { HistoryChart, SeverityChart } from "../components/ActivityChart.jsx";
import ActivityFeed from "../components/ActivityFeed.jsx";
import AgentStatus from "../components/AgentStatus.jsx";
import { SeverityBadge } from "../components/Badge.jsx";
import { Empty, ErrorNote, Panel } from "../components/Feedback.jsx";
import StatsCards from "../components/StatsCards.jsx";
import { formatDate } from "../utils.js";

const RANGES = [
  { label: "1 h", hours: 1 },
  { label: "6 h", hours: 6 },
  { label: "24 h", hours: 24 },
  { label: "3 d", hours: 72 },
];

export default function Dashboard({ onNavigate }) {
  const [hours, setHours] = useState(24);
  const summary = useApi(() => api.metrics.summary(), [], 10000);
  const activity = useApi(() => api.metrics.fileActivity(hours), [hours], 15000);
  const threats = useApi(() => api.metrics.threatDistribution(), [], 15000);
  const history = useApi(() => api.metrics.integrityHistory(30), [], 60000);
  const health = useApi(() => api.metrics.agentHealth(), [], 10000);
  const feed = useApi(() => api.events.list({ size: 15, sort: "-ts" }), [], 5000);
  const recent = useApi(() => api.alerts.list({ size: 5, sort: "-ts" }), [], 10000);

  const firstError = [summary, activity, threats, history, health, feed, recent].find((r) => r.error);

  return (
    <div className="space-y-4">
      <ErrorNote error={firstError && firstError.error} />
      <StatsCards summary={summary.data} />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <Panel
            title="File activity"
            actions={
              <div className="flex gap-1" role="group" aria-label="Time range">
                {RANGES.map((r) => (
                  <button
                    key={r.hours}
                    type="button"
                    onClick={() => setHours(r.hours)}
                    className={`rounded px-2 py-1 text-xs ${
                      hours === r.hours ? "bg-slate-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                    }`}
                  >
                    {r.label}
                  </button>
                ))}
              </div>
            }
          >
            <ActivityChart data={activity.data} />
          </Panel>
        </div>
        <Panel title="Alerts by severity">
          <SeverityChart distribution={threats.data} />
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Live activity feed">
          <ActivityFeed events={feed.data && feed.data.items} />
        </Panel>
        <Panel
          title="Recent alerts"
          actions={
            <button type="button" onClick={() => onNavigate("alerts")} className="text-xs text-sky-400 hover:underline">
              View all
            </button>
          }
        >
          {recent.data && recent.data.items.length === 0 && <Empty>No alerts recorded.</Empty>}
          <ul className="divide-y divide-slate-800 text-sm">
            {((recent.data && recent.data.items) || []).map((a) => (
              <li key={a.id} className="flex items-center gap-3 py-2">
                <SeverityBadge severity={a.severity} />
                <span className="truncate">{a.category.replaceAll("_", " ")}</span>
                <span className="ml-auto shrink-0 text-xs text-slate-400">{formatDate(a.ts)}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Incidents per day (30 days)">
          <HistoryChart data={history.data} />
        </Panel>
        <Panel title="Endpoint health">
          <AgentStatus agents={health.data} />
        </Panel>
      </div>
    </div>
  );
}
