import { useState } from "react";
import { api } from "../api/client.js";
import { ErrorNote, Panel } from "../components/Feedback.jsx";
import PolicyManager from "../components/PolicyManager.jsx";
import { hasRole } from "../roles.js";

const field = "w-full rounded border border-slate-700 bg-slate-950 px-2 py-1 text-sm";

function CreateUser() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("viewer");
  const [error, setError] = useState(null);
  const [ok, setOk] = useState("");

  async function submit(e) {
    e.preventDefault();
    setError(null);
    setOk("");
    try {
      const res = await api.createUser({ username, password, role });
      setOk(`Created ${res.username} (${res.role}).`);
      setUsername("");
      setPassword("");
    } catch (err) {
      setError(err);
    }
  }

  return (
    <Panel title="Create dashboard user">
      <form onSubmit={submit} className="space-y-2">
        <ErrorNote error={error} />
        {ok && <p className="text-sm text-green-400">{ok}</p>}
        <label className="block text-xs">
          Username (3-64 characters)
          <input className={field} value={username} onChange={(e) => setUsername(e.target.value)} minLength={3} maxLength={64} required />
        </label>
        <label className="block text-xs">
          Password (at least 12 characters)
          <input
            type="password"
            className={field}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            minLength={12}
            maxLength={256}
            autoComplete="new-password"
            required
          />
        </label>
        <label className="block text-xs">
          Role
          <select className={field} value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="viewer">viewer (read only)</option>
            <option value="analyst">analyst (acknowledge, investigate)</option>
            <option value="admin">admin (full control)</option>
          </select>
        </label>
        <button type="submit" className="rounded bg-sky-700 px-3 py-1 text-sm hover:bg-sky-600">
          Create user
        </button>
      </form>
    </Panel>
  );
}

export default function Settings({ session }) {
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <PolicyManager session={session} />
      <div className="space-y-4">
        {hasRole(session, "admin") && <CreateUser />}
        <Panel title="Security notes">
          <ul className="list-disc space-y-1 pl-5 text-sm text-slate-300">
            <li>Risk scores prioritise investigation; they are not proof of ransomware.</li>
            <li>Baseline changes are never trusted automatically; approval needs an explicit administrator decision.</li>
            <li>The locally stored manifest key cannot protect against an attacker with administrator or root access to the endpoint.</li>
            <li>Session tokens live in this browser tab only and are discarded when the tab closes.</li>
          </ul>
        </Panel>
      </div>
    </div>
  );
}
