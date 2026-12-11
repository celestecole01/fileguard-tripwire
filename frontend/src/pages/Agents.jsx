import { useState } from "react";
import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import { StatusBadge } from "../components/Badge.jsx";
import { Empty, ErrorNote, Panel } from "../components/Feedback.jsx";
import { hasRole } from "../roles.js";
import { formatDate } from "../utils.js";

export default function Agents({ session }) {
  const admin = hasRole(session, "admin");
  const agents = useApi(() => api.agents.list(), [], 10000);
  const [error, setError] = useState(null);
  const [issued, setIssued] = useState(null);

  async function act(kind, agent) {
    const verb = kind === "revoke" ? "Revoke access for" : "Rotate the token of";
    if (!window.confirm(`${verb} ${agent.hostname}? The current token stops working immediately.`)) return;
    setError(null);
    setIssued(null);
    try {
      if (kind === "revoke") {
        await api.agents.revoke(agent.id);
      } else {
        const res = await api.agents.rotate(agent.id);
        setIssued({ host: agent.hostname, token: res.token });
      }
      agents.reload();
    } catch (e) {
      setError(e);
    }
  }

  const items = agents.data || [];
  return (
    <div className="space-y-4">
      <Panel title="Registered endpoints">
        <ErrorNote error={agents.error || error} />
        {issued && (
          <div className="mb-3 rounded border border-amber-700 bg-amber-950/50 p-3 text-sm">
            <p className="font-semibold">New token for {issued.host} (shown once)</p>
            <p className="mt-1 break-all font-mono text-xs">{issued.token}</p>
            <button type="button" onClick={() => setIssued(null)} className="mt-2 text-xs text-sky-400 hover:underline">
              I have stored it securely
            </button>
          </div>
        )}
        {items.length === 0 ? (
          <Empty>No endpoints registered yet.</Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Host</th>
                  <th className="pr-4">OS</th>
                  <th className="pr-4">Agent</th>
                  <th className="pr-4">Status</th>
                  <th className="pr-4">Last heartbeat</th>
                  <th className="pr-4">Directories</th>
                  <th className="pr-4">Files</th>
                  <th className="pr-4">Queue</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {items.map((a) => (
                  <tr key={a.id}>
                    <td className="py-2 pr-4 font-medium" title={a.id}>
                      {a.hostname}
                    </td>
                    <td className="pr-4 text-slate-300">{a.os || "\u2014"}</td>
                    <td className="pr-4 text-slate-300">{a.version || "\u2014"}</td>
                    <td className="pr-4">
                      <StatusBadge status={a.status} />
                    </td>
                    <td className="pr-4 text-slate-300">{formatDate(a.last_heartbeat)}</td>
                    <td className="pr-4">{a.monitored_dirs}</td>
                    <td className="pr-4">{a.protected_files}</td>
                    <td className="pr-4">{a.queue_depth}</td>
                    <td className="space-x-2 whitespace-nowrap">
                      {admin ? (
                        <>
                          <button type="button" onClick={() => act("rotate", a)} className="text-xs text-sky-400 hover:underline">
                            Rotate token
                          </button>
                          <button
                            type="button"
                            onClick={() => act("revoke", a)}
                            disabled={a.revoked}
                            className="text-xs text-red-400 hover:underline disabled:opacity-40"
                          >
                            Revoke
                          </button>
                        </>
                      ) : (
                        <span className="text-xs text-slate-500">admin only</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel title="Adding an endpoint">
        <p className="text-sm text-slate-300">
          Endpoints register themselves with the agent CLI (<code className="font-mono">fileguard register</code>), presenting the
          enrollment key configured in the backend environment. The backend returns a per-endpoint token once; the agent keeps
          it in a restricted token file. Enrollment is disabled until the backend has an enrollment key set.
        </p>
      </Panel>
    </div>
  );
}
