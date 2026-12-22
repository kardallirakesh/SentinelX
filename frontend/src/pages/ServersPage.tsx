import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Cpu, HardDrive, MemoryStick, Server as ServerIcon } from 'lucide-react';
import { Link, useParams } from 'react-router-dom';
import { apiRequest } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Button, EmptyState, Panel, ResourceRing, StatusPill } from '../components/common';
import type { Server } from '../types/contracts';

function reported(value: string | number | null | undefined): string {
  return value === undefined || value === null || value === '' ? 'Not reported' : String(value);
}

function formatBytes(bytes?: number | null): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return 'Not reported';
  const gb = bytes / (1024 ** 3);
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  const mb = bytes / (1024 ** 2);
  return `${mb.toFixed(0)} MB`;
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
  const servers = Array.isArray(serversQuery.data) ? serversQuery.data : [];
  const visible = servers.filter((server) => (
    (!status || server.status === status) &&
    (!search || `${server.hostname} ${(server.ipAddresses ?? []).join(' ')}`.toLowerCase().includes(search.toLowerCase()))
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
        <p className="text-[12.5px] text-[#8E8E9E]">Registered Linux fleet and agent health</p>
        <Button variant="primary" onClick={() => setWizardOpen(true)}>Add Server</Button>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {([
          ['total', counts.total, '#C4B5FD'],
          ['online', counts.online, '#4ADE80'],
          ['stale', counts.stale, '#FBB064'],
          ['offline', counts.offline, '#8E8E9E'],
        ] as const).map(([label, value, color]) => (
          <section key={label} className="rounded-[12px] border border-[#22222E] bg-[#121218] p-4">
            <p className="flex items-center gap-2 text-[11.5px] capitalize text-[#8E8E9E]">
              <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: color }} />
              {label}
            </p>
            <p className="mt-2 font-mono text-2xl font-semibold text-white">{value}</p>
          </section>
        ))}
      </div>

      <div className="flex flex-wrap gap-2.5">
        <input
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder="Search hostname or IP"
          className="netops-input h-9 w-full max-w-sm rounded-[8px] px-3 text-[12.5px] placeholder:text-[#68687A]"
        />
        <select
          value={status}
          onChange={(event) => setStatus(event.target.value)}
          className="netops-input h-9 rounded-[8px] px-3 text-[12.5px]"
        >
          <option value="">All statuses</option>
          <option value="online">Online</option>
          <option value="stale">Stale</option>
          <option value="offline">Offline</option>
        </select>
      </div>

      {serversQuery.isLoading ? (
        <EmptyState title="Loading servers" detail="Waiting for the backend." />
      ) : visible.length ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {visible.map((server) => (
            <article
              key={server.id}
              className="rounded-[12px] border border-[#22222E] bg-[#121218] p-5 transition-colors hover:border-[#323244]"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <h2 className="truncate text-[15px] font-medium text-white">{server.hostname}</h2>
                  <p className="mt-1 truncate font-mono text-[12px] text-[#8E8E9E]">
                    {(server.ipAddresses ?? []).join(', ') || 'IP not reported'}
                  </p>
                </div>
                <StatusPill status={server.status} />
              </div>
              <p className="mt-3 text-[12.5px] text-[#9E9EAE]">
                {reported(server.osName)} {reported(server.osVersion)}
              </p>
              <div className="mt-4 grid grid-cols-3 gap-2 rounded-[10px] border border-[#1E1E29] bg-[#16161F] p-3 font-mono text-[11.5px] text-[#D8D8E4]">
                <span className="flex items-center gap-1.5">
                  <Cpu className="h-3.5 w-3.5 text-[#C4B5FD]" />
                  {reported(server.cpuPercent)}%
                </span>
                <span className="flex items-center gap-1.5">
                  <MemoryStick className="h-3.5 w-3.5 text-[#2DD4BF]" />
                  {reported(server.ramPercent)}%
                </span>
                <span className="flex items-center gap-1.5">
                  <HardDrive className="h-3.5 w-3.5 text-[#FBB064]" />
                  {reported(server.diskPercent)}%
                </span>
              </div>
              <div className="mt-4 flex items-center justify-between">
                <span className="text-[12px] text-[#8E8E9E]">
                  {server.openIncidentCount ?? '—'} open incidents
                </span>
                <Link
                  to={`/servers/${encodeURIComponent(server.id)}`}
                  className="inline-flex h-8 items-center rounded-[8px] border border-[#262634] bg-[#16161F] px-3 text-[12px] font-medium text-[#E6E6EE] hover:border-[#3A3A4C] hover:bg-[#1E1E2A]"
                >
                  View Details
                </Link>
              </div>
            </article>
          ))}
        </div>
      ) : (
        <EmptyState
          title="No servers"
          detail={servers.length ? 'No servers match the current filters.' : 'No registered servers have been reported.'}
        />
      )}

      {wizardOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Add server"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-[2px]"
        >
          <div className="w-full max-w-lg rounded-[12px] border border-[#2A2A3A] bg-[#121218] p-5 shadow-2xl">
            <h2 className="text-[16px] font-semibold text-white">Add server</h2>
            <label className="mt-4 block text-[12.5px] text-[#9E9EAE]">
              Server name
              <input
                value={serverName}
                onChange={(event) => setServerName(event.target.value)}
                className="netops-input mt-1.5 h-10 w-full rounded-[8px] px-3 text-sm"
              />
            </label>
            <label className="mt-4 block text-[12.5px] text-[#9E9EAE]">
              Criticality
              <select
                value={criticality}
                onChange={(event) => setCriticality(event.target.value)}
                className="netops-input mt-1.5 h-10 w-full rounded-[8px] px-3 text-sm"
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </label>
            {enrolment && (
              <div className="mt-4">
                <p className="mb-2 text-[12px] text-[#8E8E9E]">One-time enrolment command</p>
                <pre className="netops-scrollbar max-h-40 overflow-auto whitespace-pre-wrap rounded-[8px] border border-[#262634] bg-[#0B0B0F] p-3 font-mono text-xs text-[#C4B5FD]">
                  {enrolment}
                </pre>
                <Button
                  variant="secondary"
                  className="mt-2"
                  onClick={() => void navigator.clipboard.writeText(enrolment)}
                >
                  Copy Command
                </Button>
              </div>
            )}
            <div className="mt-5 flex justify-end gap-2">
              <Button
                variant="ghost"
                onClick={() => { setWizardOpen(false); setEnrolment(null); }}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={enrolmentLoading}
                onClick={() => void createEnrolment()}
              >
                {enrolment ? 'Refresh Command' : 'Create Enrolment'}
              </Button>
            </div>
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
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <Link to="/servers" className="text-[12.5px] text-[#8E8E9E] hover:text-white">
            ← Back to Servers
          </Link>
          {server && <StatusPill status={server.status} />}
        </div>
      </div>

      <nav
        className="netops-scrollbar flex overflow-x-auto border-b border-[#22222E]"
        aria-label="Server detail tabs"
      >
        {tabs.map((item) => (
          <button
            key={item}
            type="button"
            onClick={() => setTab(item)}
            className={`shrink-0 px-4 py-3 text-[13px] font-medium transition-colors ${
              tab === item
                ? 'border-b-2 border-[#C4B5FD] text-white'
                : 'text-[#8E8E9E] hover:text-[#E6E6EE]'
            }`}
          >
            {item}
          </button>
        ))}
      </nav>

      {serverQuery.isLoading ? (
        <EmptyState title="Loading server" detail="Waiting for server detail." />
      ) : serverQuery.isError ? (
        <EmptyState title="Server unavailable" detail="The backend could not provide this server." />
      ) : tab === 'Overview' ? (
        <div className="space-y-4">
          {/* Exact NetOps IP Address + Configuration + Resources Bento Layout */}
          <div className="grid gap-4 xl:grid-cols-12">
            <Panel
              title="IP Address"
              className="xl:col-span-4 flex flex-col"
              bodyClassName="flex flex-1 flex-col justify-between p-5 pt-4"
            >
              <div>
                <p className="font-mono text-[30px] font-semibold leading-tight tracking-tight text-white">
                  {server?.ipAddresses?.[0] ?? 'Not reported'}
                </p>
                <p className="mt-1 text-[12px] text-[#8E8E9E]">Primary IP address</p>
              </div>
              <div className="mt-6 space-y-4 border-t border-[#1F1F2B] pt-5">
                <div>
                  <p className="text-[11.5px] text-[#7E7E90]">All IP addresses</p>
                  <p className="mt-0.5 font-mono text-[12.5px] text-[#E8E8F0]">
                    {server?.ipAddresses?.length ? server.ipAddresses.join(', ') : '—'}
                  </p>
                </div>
                <div>
                  <p className="text-[11.5px] text-[#7E7E90]">OS / Kernel</p>
                  <p className="mt-0.5 text-[12.5px] text-[#E8E8F0]">
                    {reported(server?.osName)} {reported(server?.osVersion)} · {reported(server?.kernel)}
                  </p>
                </div>
                <div>
                  <p className="text-[11.5px] text-[#7E7E90]">Agent Version</p>
                  <p className="mt-0.5 font-mono text-[12.5px] text-[#E8E8F0]">
                    {reported(server?.agentVersion)}
                  </p>
                </div>
              </div>
            </Panel>

            <div className="flex flex-col gap-4 xl:col-span-8">
              <Panel title="Configuration" bodyClassName="p-5 pt-4">
                <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                  <div className="flex items-center gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#262634] bg-[#181822] text-[#A4A4B4]">
                      <Cpu className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-[11px] text-[#7E7E90]">Processor (CPU)</p>
                      <p className="mt-0.5 truncate font-mono text-[13px] font-medium text-white">
                        {server?.cpuCores != null ? `${server.cpuCores} Cores` : 'Not reported'}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#262634] bg-[#181822] text-[#A4A4B4]">
                      <MemoryStick className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-[11px] text-[#7E7E90]">Memory (RAM)</p>
                      <p className="mt-0.5 truncate font-mono text-[13px] font-medium text-white">
                        {formatBytes(server?.totalRamBytes)}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#262634] bg-[#181822] text-[#A4A4B4]">
                      <HardDrive className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-[11px] text-[#7E7E90]">Disk Size</p>
                      <p className="mt-0.5 truncate font-mono text-[13px] font-medium text-white">
                        {formatBytes(server?.diskSizeBytes)}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#262634] bg-[#181822] text-[#A4A4B4]">
                      <ServerIcon className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-[11px] text-[#7E7E90]">Architecture</p>
                      <p className="mt-0.5 truncate font-mono text-[13px] font-medium text-white">
                        {reported(server?.architecture)}
                      </p>
                    </div>
                  </div>
                </div>
                <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-[#1F1F2B] pt-4 text-[12.5px]">
                  <span className="text-[#9494A6]">
                    Uptime:{' '}
                    <strong className="font-mono font-medium text-white">
                      {server?.uptimeSeconds == null ? 'Not reported' : `${server.uptimeSeconds}s`}
                    </strong>
                  </span>
                  <span className="text-[#9494A6]">
                    Hostname:{' '}
                    <strong className="font-medium text-white">{reported(server?.hostname)}</strong>
                  </span>
                </div>
              </Panel>

              <Panel title="Resources" bodyClassName="p-5 pt-4">
                <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                  <ResourceRing
                    label="Processor (CPU)"
                    valueText={server?.cpuCores != null ? `${server.cpuCores} Cores` : 'CPU'}
                    percent={server?.cpuPercent ?? 0}
                    color="#C4B5FD"
                  />
                  <ResourceRing
                    label="Memory (RAM)"
                    valueText={formatBytes(server?.totalRamBytes)}
                    percent={server?.ramPercent ?? 0}
                    color="#2DD4BF"
                  />
                  <ResourceRing
                    label="Disk"
                    valueText={formatBytes(server?.diskSizeBytes)}
                    percent={server?.diskPercent ?? 0}
                    color="#FBB064"
                  />
                  <ResourceRing
                    label="Incidents"
                    valueText={`${server?.openIncidentCount ?? 0} open`}
                    percent={Math.min(100, (server?.openIncidentCount ?? 0) * 20)}
                    color="#F44E5E"
                  />
                </div>
              </Panel>
            </div>
          </div>

          <Panel title="Inventory">
            <dl className="grid gap-4 text-[13px] sm:grid-cols-2 lg:grid-cols-3">
              {[
                ['OS', server?.osName],
                ['Version', server?.osVersion],
                ['Kernel', server?.kernel],
                ['Architecture', server?.architecture],
                ['Uptime', server?.uptimeSeconds == null ? undefined : `${server.uptimeSeconds}s`],
                ['CPU cores', server?.cpuCores],
                ['Total RAM', server?.totalRamBytes],
                ['Disk size', server?.diskSizeBytes],
                ['IP addresses', (server?.ipAddresses ?? []).join(', ')],
                ['Agent version', server?.agentVersion],
              ].map(([label, value]) => (
                <div key={label} className="rounded-[8px] border border-[#1E1E29] bg-[#16161F] p-3">
                  <dt className="text-[11px] text-[#7E7E90]">{label}</dt>
                  <dd className="mt-1 font-mono text-[#F4F4F6]">{String(value ?? 'Not reported')}</dd>
                </div>
              ))}
            </dl>
          </Panel>
        </div>
      ) : (
        <Panel title={tab}>
          <EmptyState
            title="Not available yet"
            detail={`${tab} data is not supported by the backend contract yet.`}
          />
        </Panel>
      )}
    </div>
  );
}
