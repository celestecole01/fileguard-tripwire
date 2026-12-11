import { useState } from "react";
import { api, auth } from "../api/client.js";
import { ErrorNote } from "./Feedback.jsx";

export default function Login({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await api.login(username, password);
      auth.set(res.access_token);
      const me = await api.me();
      setPassword("");
      onLogin({ username: me.username, role: me.role });
    } catch (err) {
      auth.clear();
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-950 p-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-6">
        <div>
          <h1 className="text-xl font-bold">FileGuard</h1>
          <p className="text-sm text-slate-400">Sign in to the security dashboard</p>
        </div>
        <ErrorNote error={error} />
        <label className="block text-sm">
          Username
          <input
            className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            required
            maxLength={64}
          />
        </label>
        <label className="block text-sm">
          Password
          <input
            type="password"
            className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-3 py-2"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
            maxLength={256}
          />
        </label>
        <button
          type="submit"
          disabled={busy}
          className="w-full rounded bg-sky-600 px-3 py-2 font-semibold hover:bg-sky-500 disabled:opacity-50"
        >
          {busy ? "Signing in\u2026" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
