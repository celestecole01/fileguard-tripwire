import { useEffect, useState } from "react";
import { api, auth } from "./api/client.js";
import { Loading } from "./components/Feedback.jsx";
import Login from "./components/Login.jsx";
import Navbar from "./components/Navbar.jsx";
import Sidebar from "./components/Sidebar.jsx";
import Agents from "./pages/Agents.jsx";
import Alerts from "./pages/Alerts.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import Files from "./pages/Files.jsx";
import Incidents from "./pages/Incidents.jsx";
import Settings from "./pages/Settings.jsx";

const VIEWS = {
  dashboard: Dashboard,
  files: Files,
  alerts: Alerts,
  incidents: Incidents,
  agents: Agents,
  settings: Settings,
};

export default function App() {
  const [session, setSession] = useState(null);
  const [checking, setChecking] = useState(Boolean(auth.token));
  const [page, setPage] = useState("dashboard");

  useEffect(() => {
    if (!auth.token) return;
    api
      .me()
      .then((me) => setSession({ username: me.username, role: me.role }))
      .catch(() => auth.clear())
      .finally(() => setChecking(false));
  }, []);

  useEffect(() => {
    const onLogout = () => setSession(null);
    window.addEventListener("fg:logout", onLogout);
    return () => window.removeEventListener("fg:logout", onLogout);
  }, []);

  async function logout() {
    try {
      await api.logout();
    } catch {
      // the token may already be invalid; sign out locally either way
    }
    auth.clear();
    setSession(null);
    setPage("dashboard");
  }

  if (checking) return <Loading label="Checking session" />;
  if (!session) return <Login onLogin={setSession} />;

  const View = VIEWS[page] || Dashboard;
  return (
    <div className="flex min-h-screen flex-col">
      <Navbar session={session} onLogout={logout} />
      <div className="flex flex-1">
        <Sidebar page={page} onNavigate={setPage} />
        <main className="min-w-0 flex-1 p-6">
          <View session={session} onNavigate={setPage} />
        </main>
      </div>
    </div>
  );
}
