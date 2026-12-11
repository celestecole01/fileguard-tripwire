import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";

export default function Navbar({ session, onLogout }) {
  const { data, error } = useApi(() => api.health(), [], 15000);
  const online = Boolean(data) && !error;
  return (
    <header className="flex items-center justify-between border-b border-slate-800 bg-slate-900 px-6 py-3">
      <div>
        <h1 className="text-lg font-bold tracking-tight">FileGuard</h1>
        <p className="text-xs text-slate-400">File integrity and ransomware early-warning</p>
      </div>
      <div className="flex items-center gap-4 text-sm">
        <span className={online ? "text-green-400" : "text-red-400"}>
          Backend: {online ? "online" : "unreachable"}
        </span>
        {session && (
          <>
            <span className="text-slate-300">
              {session.username} <span className="rounded bg-slate-800 px-2 py-0.5 text-xs">{session.role}</span>
            </span>
            <button
              type="button"
              onClick={onLogout}
              className="rounded border border-slate-600 px-3 py-1 hover:bg-slate-800"
            >
              Sign out
            </button>
          </>
        )}
      </div>
    </header>
  );
}
