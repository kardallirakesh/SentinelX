import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Cpu, HardDrive, MemoryStick } from 'lucide-react';
import { Link, useParams } from 'react-router-dom';
import { apiRequest } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Button, EmptyState, Panel } from '../components/common';
import type { Server } from '../types/contracts';

function reported(value: string | number | undefined): string {
  return value === undefined || value === '' ? 'Not reported' : String(value);
}

export function ServersPage() {
  const { accessToken } = useAuth();
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [wizardOpen, setWizardOpen] = useState(false);
  const [serverName, setServerName] = useState('');
  const [criticality, setCriticality] = useState('medium');
  const [enrolment, setEnrolment] = useState<string | null>(null);
  const [enrolmentLoading, setEnrolmentLoading] = useState(false);

  const serversQuery = useQuery({
    queryKey: ['servers', accessToken],
    queryFn: () => apiRequest<Server[]>('/servers', accessToken),
  });
  const servers = serversQuery.data ?? [];
  const visible = servers.filter((server) => (
    (!status || server.status === status) &&
    (!search || `${server.hostname} ${server.ipAddresses.join(' ')}`.toLowerCase().includes(search.toLowerCase()))
  ));

  const createEnrolment = async () => {
    if (!serverName.trim()) return;
    setEnrolmentLoading(true);
    try {
      const response = await apiRequest<{ command?: string }>('/agents/enroll', accessToken, {
        method: 'POST',
        body: JSON.stringify({ name: serverName.trim(), criticality }),
      });
      setEnrolment(response.command ?? 'Not available');
    } catch (error) {
      setEnrolment(error instanceof Error ? error.message : 'Enrolment command is not available.');
    } finally {
      setEnrolmentLoading(false);
    }
  };

  const counts = {
    total: servers.length,
    online: servers.filter((server) => server.status === 'online').length,
    stale: servers.filter((server) => server.status === 'stale').length,
    offline: servers.filter((server) => server.status === 'offline').length,
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div><h1 className="text-xl font-semibold">Servers</h1><p className="text-sm text-[#8B98AD]">Registered Linux fleet</p></div>
        <Button variant="primary" onClick={() => setWizardOpen(true)}>Add Server</Button>
      </div>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {Object.entries(counts).map(([label, value]) => <section key={label} className="rounded-[8px] border border-[#1F2B45] bg-[#0D1424] p-4"><p className="text-xs capitalize text-[#8B98AD]">{label}</p><p className="mt-2 font-mono text-xl">{value}</p></section>)}
      </div>
      <div className="flex flex-wrap gap-2">
        <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search hostname or IP" className="h-9 w-full max-w-sm rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3 text-sm" />
        <select value={status} onChange={(event) => setStatus(event.target.value)} className="h-9 rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3 text-sm">
          <option value="">All statuses</option><option value="online">Online</option><option value="stale">Stale</option><option value="offline">Offline</option>
        </select>
      </div>
      {serversQuery.isLoading ? <EmptyState title="Loading servers" detail="Waiting for the backend." /> :
        visible.length ? (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {visible.map((server) => (
              <article key={server.id} className="rounded-[8px] border border-[#1F2B45] bg-[#0D1424] p-4">
                <div className="flex items-start justify-between gap-3"><div><h2 className="font-semibold">{server.hostname}</h2><p className="mt-1 font-mono text-xs text-[#8B98AD]">{server.ipAddresses.join(', ') || 'IP not reported'}</p></div><span className="text-xs capitalize text-[#8B98AD]">{server.status}</span></div>
                <p className="mt-3 text-sm text-[#8B98AD]">{reported(server.osName)} {reported(server.osVersion)}</p>
                <div className="mt-4 grid grid-cols-3 gap-2 text-xs"><span><Cpu className="mr-1 inline h-3 w-3" />{reported(server.cpuPercent)}%</span><span><MemoryStick className="mr-1 inline h-3 w-3" />{reported(server.ramPercent)}%</span><span><HardDrive className="mr-1 inline h-3 w-3" />{reported(server.diskPercent)}%</span></div>
                <div className="mt-4 flex items-center justify-between"><span className="text-xs text-[#8B98AD]">{server.openIncidentCount ?? '—'} open incidents</span><Link to={`/servers/${encodeURIComponent(server.id)}`} className="inline-flex h-9 items-center rounded-[6px] border border-[#1F2B45] px-3 text-sm hover:bg-[#141D31]">View Details</Link></div>
              </article>
            ))}
          </div>
        ) : <EmptyState title="No servers" detail={servers.length ? 'No servers match the current filters.' : 'No registered servers have been reported.'} />}

      {wizardOpen && (
        <div role="dialog" aria-modal="true" aria-label="Add server" className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <div className="w-full max-w-lg rounded-[8px] border border-[#1F2B45] bg-[#141D31] p-5">
            <h2 className="text-lg font-semibold">Add server</h2>
            <label className="mt-4 block text-sm">Server name<input value={serverName} onChange={(event) => setServerName(event.target.value)} className="mt-1 h-10 w-full rounded-[6px] border border-[#1F2B45] bg-[#0D1424] px-3" /></label>
            <label className="mt-4 block text-sm">Criticality<select value={criticality} onChange={(event) => setCriticality(event.target.value)} className="mt-1 h-10 w-full rounded-[6px] border border-[#1F2B45] bg-[#0D1424] px-3"><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select></label>
            {enrolment && <div className="mt-4"><p className="mb-2 text-sm text-[#8B98AD]">One-time enrolment command</p><pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded-[6px] border border-[#1F2B45] bg-[#070B14] p-3 font-mono text-xs">{enrolment}</pre><Button variant="secondary" className="mt-2" onClick={() => void navigator.clipboard.writeText(enrolment)}>Copy Command</Button></div>}
            <div className="mt-5 flex justify-end gap-2"><Button variant="ghost" onClick={() => { setWizardOpen(false); setEnrolment(null); }}>Cancel</Button><Button variant="primary" loading={enrolmentLoading} onClick={() => void createEnrolment()}>{enrolment ? 'Refresh Command' : 'Create Enrolment'}</Button></div>
          </div>
        </div>
      )}
    </div>
  );
}

export function ServerDetailPage() {
  const { id } = useParams();
  const { accessToken } = useAuth();
  const [tab, setTab] = useState('Overview');

  const serverQuery = useQuery({
    queryKey: ['server', accessToken, id],
    queryFn: () => apiRequest<Server>(`/servers/${encodeURIComponent(id ?? '')}`, accessToken),
  });
  const server = serverQuery.data;
  const tabs = ['Overview', 'Metrics', 'Processes', 'Services and Ports', 'Users and Logins', 'Firewall', 'Security'];

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div><Link to="/servers" className="text-sm text-[#8B98AD] hover:text-[#E6EDF7]">← Back to Servers</Link><h1 className="mt-2 text-xl font-semibold">{server?.hostname ?? 'Server detail'}</h1></div>
      </div>
      <nav className="flex overflow-x-auto border-b border-[#1F2B45]" aria-label="Server detail tabs">
        {tabs.map((item) => <button key={item} type="button" onClick={() => setTab(item)} className={`shrink-0 px-4 py-3 text-sm ${tab === item ? 'border-b-2 border-[#22D3EE] text-[#E6EDF7]' : 'text-[#8B98AD]'}`}>{item}</button>)}
      </nav>
      {serverQuery.isLoading ? <EmptyState title="Loading server" detail="Waiting for server detail." /> :
        serverQuery.isError ? <EmptyState title="Server unavailable" detail="The backend could not provide this server." /> :
        tab === 'Overview' ? (
          <Panel title="Inventory">
            <dl className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
              {[
                ['OS', server?.osName], ['Version', server?.osVersion], ['Kernel', server?.kernel], ['Architecture', server?.architecture],
                ['Uptime', server?.uptimeSeconds === undefined ? undefined : `${server.uptimeSeconds}s`],
                ['CPU cores', server?.cpuCores], ['Total RAM', server?.totalRamBytes], ['Disk size', server?.diskSizeBytes],
                ['IP addresses', server?.ipAddresses.join(', ')], ['Agent version', server?.agentVersion],
              ].map(([label, value]) => <div key={label}><dt className="text-xs text-[#8B98AD]">{label}</dt><dd className="mt-1 font-mono">{String(value ?? 'Not reported')}</dd></div>)}
            </dl>
          </Panel>
        ) : <Panel title={tab}><EmptyState title="Not available yet" detail={`${tab} data is not supported by the backend contract yet.`} /></Panel>}
    </div>
  );
}
