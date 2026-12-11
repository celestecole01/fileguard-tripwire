export const PAGES = [
  { id: "dashboard", label: "Dashboard" },
  { id: "files", label: "File Integrity" },
  { id: "alerts", label: "Alerts" },
  { id: "incidents", label: "Incidents" },
  { id: "agents", label: "Endpoints" },
  { id: "settings", label: "Policy & Settings" },
];

export default function Sidebar({ page, onNavigate }) {
  return (
    <nav aria-label="Main" className="w-56 shrink-0 border-r border-slate-800 bg-slate-900 p-3">
      <ul className="space-y-1">
        {PAGES.map((p) => (
          <li key={p.id}>
            <button
              type="button"
              onClick={() => onNavigate(p.id)}
              aria-current={page === p.id ? "page" : undefined}
              className={`w-full rounded px-3 py-2 text-left text-sm ${
                page === p.id ? "bg-slate-700 font-semibold text-white" : "text-slate-300 hover:bg-slate-800"
              }`}
            >
              {p.label}
            </button>
          </li>
        ))}
      </ul>
    </nav>
  );
}
