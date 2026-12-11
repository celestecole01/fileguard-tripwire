import { api } from "../api/client.js";
import { useApi } from "../api/useApi.js";
import CanaryStatus from "../components/CanaryStatus.jsx";
import IntegrityExplorer from "../components/IntegrityExplorer.jsx";
import MonitoringControls from "../components/MonitoringControls.jsx";

export default function Files({ session }) {
  const agents = useApi(() => api.agents.list(), [], 30000);
  return (
    <div className="space-y-4">
      <IntegrityExplorer agents={agents.data} />
      <div className="grid gap-4 lg:grid-cols-2">
        <CanaryStatus />
        <MonitoringControls session={session} agents={agents.data} />
      </div>
    </div>
  );
}
