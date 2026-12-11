import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { EVENT_COLORS, SEVERITY_COLORS, formatTime } from "../utils.js";
import { Empty } from "./Feedback.jsx";

const tooltipStyle = { backgroundColor: "#0f172a", border: "1px solid #334155", color: "#e2e8f0" };
const AXIS = { fill: "#94a3b8", fontSize: 12 };

// File events per hour, stacked by event type. Data: GET /api/metrics/file-activity.
export default function ActivityChart({ data }) {
  if (!data || data.length === 0) return <Empty>No file events recorded in this period.</Empty>;
  const rows = data.map((d) => ({ ...d, label: formatTime(d.bucket_ts) }));
  return (
    <ResponsiveContainer width="100%" height={260}>
      <BarChart data={rows}>
        <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
        <XAxis dataKey="label" tick={AXIS} />
        <YAxis allowDecimals={false} tick={AXIS} />
        <Tooltip contentStyle={tooltipStyle} />
        <Legend />
        {Object.entries(EVENT_COLORS).map(([key, color]) => (
          <Bar key={key} dataKey={key} stackId="events" fill={color} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  );
}

// Alert counts by severity. Data: GET /api/metrics/threat-distribution -> { severity: {...} }.
export function SeverityChart({ distribution }) {
  const entries = Object.entries((distribution && distribution.severity) || {});
  if (entries.length === 0) return <Empty>No alerts recorded.</Empty>;
  const rows = entries.map(([name, value]) => ({ name, value }));
  return (
    <ResponsiveContainer width="100%" height={260}>
      <PieChart>
        <Pie data={rows} dataKey="value" nameKey="name" outerRadius={90} label>
          {rows.map((r) => (
            <Cell key={r.name} fill={SEVERITY_COLORS[r.name] || "#64748b"} />
          ))}
        </Pie>
        <Tooltip contentStyle={tooltipStyle} />
        <Legend />
      </PieChart>
    </ResponsiveContainer>
  );
}

// Incidents per day by severity. Data: GET /api/metrics/integrity-history.
export function HistoryChart({ data }) {
  if (!data || data.length === 0) return <Empty>No incidents in this period.</Empty>;
  return (
    <ResponsiveContainer width="100%" height={260}>
      <BarChart data={data}>
        <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
        <XAxis dataKey="date" tick={AXIS} />
        <YAxis allowDecimals={false} tick={AXIS} />
        <Tooltip contentStyle={tooltipStyle} />
        <Legend />
        {Object.entries(SEVERITY_COLORS).map(([key, color]) => (
          <Bar key={key} dataKey={key} stackId="sev" fill={color} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  );
}
