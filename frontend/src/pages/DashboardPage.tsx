import { useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  Cpu,
  Download,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { API_BASE_URL, apiRequest } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import {
  Button,
  EmptyState,
  Panel,
  ResourceRing,
  SeverityBadge,
} from '../components/common';
import type { Incident, MetricSeries, Paginated, SecurityEvent, Server } from '../types/contracts';

const TOOLTIP_STYLE = {
  backgroundColor: '#16161F',
  border: '1px solid #2A2A3A',
  borderRadius: '8px',
  color: '#F4F4F6',
  fontSize: '12px',
  boxShadow: '0 8px 24px rgba(0,0,0,0.45)',
};

export function DashboardPage() {
  const { accessToken } = useAuth();
  const queryClient = useQueryClient();
  const [paused, setPaused] = useState(false);
  const [typeFilter, setTypeFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [page, setPage] = useState(1);

  const serversQuery = useQuery({
    queryKey: ['servers', accessToken],
    queryFn: () => apiRequest<Server[]>('/servers', accessToken),
  });
  const eventsQuery = useQuery({
    queryKey: ['events', accessToken, page, typeFilter, sourceFilter, severityFilter],
    queryFn: () => apiRequest<Paginated<SecurityEvent>>(
      `/events?page=${page}&pageSize=25${typeFilter ? `&type=${encodeURIComponent(typeFilter)}` : ''}${sourceFilter ? `&source=${encodeURIComponent(sourceFilter)}` : ''}${severityFilter ? `&severity=${encodeURIComponent(severityFilter)}` : ''}`,
      accessToken,
    ),
  });
  const incidentsQuery = useQuery({
    queryKey: ['incidents', accessToken],
    queryFn: () => apiRequest<Paginated<Incident>>('/incidents?page=1&pageSize=100', accessToken),
  });
  const metricsQuery = useQuery({
    queryKey: ['metrics', accessToken],
    queryFn: () => apiRequest<MetricSeries>('/metrics/latest', accessToken),
  });

  const events = Array.isArray(eventsQuery.data?.items) ? eventsQuery.data.items : [];
  const incidents = Array.isArray(incidentsQuery.data?.items) ? incidentsQuery.data.items : [];
  const servers = Array.isArray(serversQuery.data) ? serversQuery.data : [];
  const metricSeries = metricsQuery.data;
  const hasError = serversQuery.isError || eventsQuery.isError || incidentsQuery.isError || metricsQuery.isError;

  const filteredEvents = useMemo(() => events, [events]);

  const exportCsv = () => {
    if (!filteredEvents.length) return;
    const header = ['time', 'type', 'source_ip', 'user', 'server', 'severity', 'message'];
    const rows = filteredEvents.map((event) => [
      event.timestampUtc, event.type, event.sourceIp ?? '', event.username ?? '',
      event.serverHostname ?? event.serverId, event.severity, event.message,
    ]);
    const csv = [header, ...rows]
      .map((row) => row.map((value) => `"${String(value).replace(/"/g, '""')}"`).join(','))
      .join('\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sentinelx-events.csv';
    link.click();
    URL.revokeObjectURL(url);
  };

  const refresh = async () => {
    await queryClient.invalidateQueries();
  };

  const clearFilters = () => {
    setTypeFilter('');
    setSourceFilter('');
    setSeverityFilter('');
    setPage(1);
  };

  const statusCounts = servers.reduce(
    (counts, server) => ({ ...counts, [server.status]: counts[server.status] + 1 }),
    { online: 0, stale: 0, offline: 0 } as Record<'online' | 'stale' | 'offline', number>,
  );

  const primaryServer = servers.find((s) => s.status === 'online') ?? servers[0];
  const primaryIp = primaryServer?.ipAddresses?.[0] ?? primaryServer?.hostname ?? '—';
  const activeIncidentCount = incidents.filter((incident) => incident.status !== 'closed').length;
  const riskScores = incidents
    .map((incident) => incident.riskScore)
    .filter((score): score is number => typeof score === 'number' && Number.isFinite(score));
  const highestRisk = riskScores.length ? Math.max(...riskScores) : null;

  const latestCpu = Array.isArray(metricSeries?.cpu) && metricSeries.cpu.length
    ? metricSeries.cpu[metricSeries.cpu.length - 1]?.value
    : primaryServer?.cpuPercent;
  const latestRam = Array.isArray(metricSeries?.ram) && metricSeries.ram.length
    ? metricSeries.ram[metricSeries.ram.length - 1]?.value
    : primaryServer?.ramPercent;
  const latestDisk = metricSeries?.diskUsagePercent ?? primaryServer?.diskPercent;

  const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);

  const cpuRamData = useMemo(
    () => (Array.isArray(metricSeries?.cpu) ? metricSeries.cpu : []).map((point, index) => ({
      time: point.timestampUtc,
      cpu: point.value,
      ram: Array.isArray(metricSeries?.ram) ? metricSeries.ram[index]?.value : undefined,
    })),
    [metricSeries],
  );

  const networkData = useMemo(
    () => (Array.isArray(metricSeries?.networkDownload) ? metricSeries.networkDownload : []).map((point, index) => ({
      time: point.timestampUtc,
      download: point.value,
      upload: Array.isArray(metricSeries?.networkUpload) ? (metricSeries.networkUpload[index]?.value ?? 0) : 0,
    })),
    [metricSeries],
  );

  const sshData = useMemo(
    () => (Array.isArray(metricSeries?.sshFailed) ? metricSeries.sshFailed : []).map((point, index) => ({
      time: point.timestampUtc,
      failed: point.value,
      successful: Array.isArray(metricSeries?.sshSuccessful) ? (metricSeries.sshSuccessful[index]?.value ?? 0) : 0,
    })),
    [metricSeries],
  );

  const severityData = useMemo(
    () => [
      { name: 'Informational', value: incidents.filter((i) => i.severity === 'informational').length, color: '#C4B5FD' },
      { name: 'Low', value: incidents.filter((i) => i.severity === 'low').length, color: '#2DD4BF' },
      { name: 'Medium', value: incidents.filter((i) => i.severity === 'medium').length, color: '#FBB064' },
      { name: 'High / Critical', value: incidents.filter((i) => i.severity === 'high' || i.severity === 'critical').length, color: '#F44E5E' },
    ],
    [incidents],
  );

  const latestNetworkTotal = networkData.length
    ? `${Math.round(networkData[networkData.length - 1].download)} / ${Math.round(networkData[networkData.length - 1].upload)} B/s`
    : undefined;

  return (
    <div className="space-y-4">
      {/* Compact controls bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-[12.5px] text-[#8E8E9E]">
          {servers.length > 0
            ? `Monitoring ${servers.length} registered host${servers.length === 1 ? '' : 's'} · ${statusCounts.online} active`
            : 'Real-time operational telemetry'}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={() => void refresh()}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          <Button variant="warning" onClick={() => setPaused((value) => !value)}>
            {paused ? 'Resume Live' : 'Pause Live'}
          </Button>
          <Button
            variant="secondary"
            onClick={exportCsv}
            disabled={!filteredEvents.length}
            disabledReason="No filtered events to export"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </Button>
        </div>
      </div>

      {hasError && (
        <div
          className="rounded-[12px] border border-[#F44E5E]/45 bg-[#F44E5E]/10 px-4 py-3 text-[13px] text-[#FF8A95]"
          role="alert"
        >
          Backend data unavailable. Confirm FastAPI is running at {API_BASE_URL}.
        </div>
      )}

      {/* Row 1: Exact NetOps Asymmetric Bento Grid (Left Tall IP/Fleet Card + Right Stacked Configuration & Resources Cards) */}
      <div className="grid gap-4 xl:grid-cols-12">
        <Panel title="IP Address" className="xl:col-span-4 flex flex-col" bodyClassName="flex flex-1 flex-col justify-between p-5 pt-4">
          <div>
            <p className="font-mono text-[30px] font-semibold leading-tight tracking-tight text-white">
              {primaryIp}
            </p>
            <p className="mt-1 text-[12px] text-[#8E8E9E]">
              {primaryServer ? `Primary server · ${primaryServer.hostname}` : 'Primary IP address'}
            </p>
          </div>

          <div className="mt-6 space-y-4 border-t border-[#1F1F2B] pt-5">
            <div>
              <p className="text-[11.5px] text-[#7E7E90]">Servers</p>
              <p className="mt-0.5 font-mono text-[12.5px] text-[#E8E8F0]">
                {statusCounts.online} online / {statusCounts.stale} stale / {statusCounts.offline} offline
              </p>
            </div>
            <div>
              <p className="text-[11.5px] text-[#7E7E90]">Blocked IPs</p>
              <p className="mt-0.5 text-[12.5px] text-[#D8D8E4]">Not available</p>
            </div>
            <div>
              <p className="text-[11.5px] text-[#7E7E90]">Verified actions</p>
              <p className="mt-0.5 text-[12.5px] text-[#D8D8E4]">Not available</p>
            </div>
          </div>
        </Panel>

        <div className="flex flex-col gap-4 xl:col-span-8">
          {/* Top-right: Configuration-style metrics strip */}
          <Panel title="Configuration" bodyClassName="p-5 pt-4">
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#262634] bg-[#181822] text-[#A4A4B4]">
                  <Cpu className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <p className="truncate text-[11px] text-[#7E7E90]">Servers</p>
                  <p className="mt-0.5 truncate font-mono text-[13px] font-medium text-white">
                    {servers.length} Total
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#262634] bg-[#181822] text-[#A4A4B4]">
                  <Activity className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <p className="truncate text-[11px] text-[#7E7E90]">Total events</p>
                  <p className="mt-0.5 truncate font-mono text-[13px] font-medium text-white">
                    {eventsQuery.data?.total ?? '—'}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#262634] bg-[#181822] text-[#A4A4B4]">
                  <AlertTriangle className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <p className="truncate text-[11px] text-[#7E7E90]">Active incidents</p>
                  <p className="mt-0.5 truncate font-mono text-[13px] font-medium text-white">
                    {activeIncidentCount || '—'}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[#262634] bg-[#181822] text-[#A4A4B4]">
                  <ShieldAlert className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <p className="truncate text-[11px] text-[#7E7E90]">Highest risk</p>
                  <p className="mt-0.5 truncate font-mono text-[13px] font-medium text-white">
                    {highestRisk !== null ? highestRisk : '—'}
                  </p>
                </div>
              </div>
            </div>

            <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-[#1F1F2B] pt-4 text-[12.5px]">
              <span className="text-[#9494A6]">
                Active Host:{' '}
                <strong className="font-medium text-white">
                  {primaryServer ? `${primaryServer.hostname} (${primaryServer.status})` : 'No host reported'}
                </strong>
              </span>
              <span className="text-[#9494A6]">
                Stream:{' '}
                <strong className="font-medium text-white">
                  {paused ? 'Paused' : 'Live telemetry'}
                </strong>
              </span>
            </div>
          </Panel>

          {/* Bottom-right: Resources Donut Ring Gauges (100% matching NetOps reference!) */}
          <Panel title="Resources" bodyClassName="p-5 pt-4">
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
              <ResourceRing
                label="Processor (CPU)"
                valueText={isNum(latestCpu) ? `${latestCpu.toFixed(1)}%` : 'Not reported'}
                percent={isNum(latestCpu) ? latestCpu : 0}
                color="#C4B5FD"
              />
              <ResourceRing
                label="Memory (RAM)"
                valueText={isNum(latestRam) ? `${latestRam.toFixed(1)}%` : 'Not reported'}
                percent={isNum(latestRam) ? latestRam : 0}
                color="#2DD4BF"
              />
              <ResourceRing
                label="Disk Usage"
                valueText={isNum(latestDisk) ? `${latestDisk.toFixed(1)}%` : 'Not reported'}
                percent={isNum(latestDisk) ? latestDisk : 0}
                color="#FBB064"
              />
              <ResourceRing
                label="Risk Score"
                valueText={highestRisk !== null ? `${highestRisk} / 100` : 'No incidents'}
                percent={highestRisk ?? 0}
                color="#F44E5E"
              />
            </div>
          </Panel>
        </div>
      </div>

      {/* Row 2: Two Equal Area Charts matching NetOps CPU Usage cards */}
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel
          title="CPU and RAM"
          unit="%"
          rightMeta={
            isNum(latestCpu) && latestCpu >= 80 ? (
              <span className="inline-flex items-center gap-1.5 text-[11.5px] font-medium text-[#FBB064]">
                <AlertTriangle className="h-3.5 w-3.5" />
                Above 80%
              </span>
            ) : (
              <span className="text-[11.5px] text-[#7E7E90]">{paused ? 'Paused' : 'Live'}</span>
            )
          }
        >
          {metricsQuery.isLoading ? (
            <EmptyState title="Loading metrics" detail="Waiting for backend metrics." />
          ) : cpuRamData.length ? (
            <div className="h-60">
              <ResponsiveContainer>
                <AreaChart data={cpuRamData} margin={{ top: 10, right: 8, left: -18, bottom: 0 }}>
                  <defs>
                    <linearGradient id="netopsCpuFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#C4B5FD" stopOpacity={0.22} />
                      <stop offset="100%" stopColor="#C4B5FD" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="netopsRamFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#2DD4BF" stopOpacity={0.14} />
                      <stop offset="100%" stopColor="#2DD4BF" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#22222E" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="time" hide />
                  <YAxis domain={[0, 100]} stroke="#6E6E80" fontSize={11} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#C4B5FD" strokeWidth={1.6} fill="url(#netopsCpuFill)" dot={false} />
                  <Area type="monotone" dataKey="ram" name="RAM %" stroke="#2DD4BF" strokeWidth={1.4} fill="url(#netopsRamFill)" dot={false} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState title="No metric history" detail="Metric history has not been reported." />
          )}
        </Panel>

        <Panel
          title="Network"
          unit="bytes/s"
          rightMeta={
            <span className="font-mono text-[11.5px] text-[#9E9EAE]">
              {latestNetworkTotal ?? (paused ? 'Paused' : 'Live')}
            </span>
          }
        >
          {networkData.length ? (
            <div className="h-60">
              <ResponsiveContainer>
                <AreaChart data={networkData} margin={{ top: 10, right: 8, left: -12, bottom: 0 }}>
                  <defs>
                    <linearGradient id="netopsNetDown" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#C4B5FD" stopOpacity={0.2} />
                      <stop offset="100%" stopColor="#C4B5FD" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="netopsNetUp" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#2DD4BF" stopOpacity={0.14} />
                      <stop offset="100%" stopColor="#2DD4BF" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#22222E" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="time" hide />
                  <YAxis stroke="#6E6E80" fontSize={11} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Area type="monotone" dataKey="download" name="Download" stroke="#C4B5FD" strokeWidth={1.6} fill="url(#netopsNetDown)" dot={false} />
                  <Area type="monotone" dataKey="upload" name="Upload" stroke="#2DD4BF" strokeWidth={1.4} fill="url(#netopsNetUp)" dot={false} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState title="No network history" detail="Network history has not been reported." />
          )}
        </Panel>
      </div>

      {/* Row 3: Horizontal Colored Bars (exact twin of bottom-left NetOps card) + Vertical Pill Mint Bars (exact twin of Bandwidth Usage card) */}
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel
          title="Incidents by severity"
          rightMeta={
            <span className="font-mono text-[11.5px] text-[#9E9EAE]">
              {incidents.length} total
            </span>
          }
        >
          {incidents.length ? (
            <div className="h-56">
              <ResponsiveContainer>
                <BarChart
                  data={severityData}
                  layout="vertical"
                  margin={{ top: 8, right: 20, left: 12, bottom: 0 }}
                  barSize={16}
                >
                  <CartesianGrid stroke="#22222E" strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} stroke="#6E6E80" fontSize={11} tickLine={false} axisLine={false} />
                  <YAxis type="category" dataKey="name" width={104} stroke="#8E8E9E" fontSize={11.5} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: 'rgba(196,181,253,0.06)' }} />
                  <Bar dataKey="value" name="Incidents" radius={[0, 4, 4, 0]}>
                    {severityData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState title="No incidents" detail="No incident severity data is currently available." />
          )}
        </Panel>

        <Panel
          title="SSH logins"
          rightMeta={
            <span className="text-[11.5px] text-[#8E8E9E]">
              Failed / Successful
            </span>
          }
        >
          {sshData.length ? (
            <div className="h-56">
              <ResponsiveContainer>
                <BarChart data={sshData} margin={{ top: 10, right: 8, left: -18, bottom: 0 }} barGap={3}>
                  <CartesianGrid stroke="#22222E" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="time" hide />
                  <YAxis allowDecimals={false} stroke="#6E6E80" fontSize={11} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} cursor={{ fill: 'rgba(45,212,191,0.06)' }} />
                  <Bar dataKey="successful" name="Successful" fill="#2DD4BF" radius={[4, 4, 0, 0]} maxBarSize={14} />
                  <Bar dataKey="failed" name="Failed" fill="#F44E5E" radius={[4, 4, 0, 0]} maxBarSize={14} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState title="No SSH history" detail="Failed and successful login history has not been reported." />
          )}
        </Panel>
      </div>

      {/* Live Events Table */}
      <Panel
        title="Live events"
        actions={<Button variant="ghost" onClick={clearFilters}>Clear Filters</Button>}
      >
        <div className="mb-4 grid gap-2.5 md:grid-cols-3">
          <input
            value={typeFilter}
            onChange={(event) => setTypeFilter(event.target.value)}
            placeholder="Filter type"
            className="netops-input h-9 rounded-[8px] px-3 text-[12.5px] placeholder:text-[#68687A]"
          />
          <input
            value={sourceFilter}
            onChange={(event) => setSourceFilter(event.target.value)}
            placeholder="Filter source IP"
            className="netops-input h-9 rounded-[8px] px-3 text-[12.5px] placeholder:text-[#68687A]"
          />
          <select
            value={severityFilter}
            onChange={(event) => setSeverityFilter(event.target.value)}
            className="netops-input h-9 rounded-[8px] px-3 text-[12.5px]"
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
        </div>

        {eventsQuery.isLoading ? (
          <EmptyState title="Loading events" detail="Waiting for the event stream." />
        ) : filteredEvents.length ? (
          <>
            <div className="netops-scrollbar overflow-x-auto">
              <table className="w-full text-left text-[12.5px]">
                <thead className="border-b border-[#22222E] text-[11px] uppercase tracking-[0.04em] text-[#7E7E90]">
                  <tr>
                    <th className="px-2 py-3 font-medium">Time</th>
                    <th className="px-2 py-3 font-medium">Type</th>
                    <th className="px-2 py-3 font-medium">Source IP</th>
                    <th className="px-2 py-3 font-medium">User</th>
                    <th className="px-2 py-3 font-medium">Server</th>
                    <th className="px-2 py-3 font-medium">Severity</th>
                    <th className="px-2 py-3 font-medium">Message</th>
                  </tr>
                </thead>
                <tbody className="font-mono text-[12px] text-[#D8D8E4]">
                  {filteredEvents.map((event) => (
                    <tr
                      key={event.id}
                      className="border-b border-[#1D1D28] transition-colors hover:bg-[#171721]"
                    >
                      <td className="whitespace-nowrap px-2 py-3 text-[#9E9EAE]">{event.timestampUtc}</td>
                      <td className="whitespace-nowrap px-2 py-3 text-[#C4B5FD]">{event.type}</td>
                      <td className="whitespace-nowrap px-2 py-3">{event.sourceIp ?? '—'}</td>
                      <td className="whitespace-nowrap px-2 py-3">{event.username ?? '—'}</td>
                      <td className="whitespace-nowrap px-2 py-3">{event.serverHostname ?? event.serverId}</td>
                      <td className="whitespace-nowrap px-2 py-3"><SeverityBadge severity={event.severity} /></td>
                      <td className="max-w-md truncate px-2 py-3 font-sans text-[#B8B8C8]">{event.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-4 flex justify-end gap-2">
              <Button
                variant="secondary"
                disabled={page <= 1}
                disabledReason="This is the first page"
                onClick={() => setPage((value) => value - 1)}
              >
                Previous
              </Button>
              <Button
                variant="secondary"
                disabled={(eventsQuery.data?.pageSize ?? 25) * page >= (eventsQuery.data?.total ?? 0)}
                disabledReason="This is the last page"
                onClick={() => setPage((value) => value + 1)}
              >
                Next
              </Button>
            </div>
          </>
        ) : (
          <EmptyState title="No events" detail="No security events match the current filters." />
        )}
      </Panel>

      {/* Recent Threats */}
      <Panel title="Recent threats">
        {incidents.length ? (
          <div className="space-y-2">
            {incidents.slice(0, 10).map((incident) => (
              <div
                key={incident.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[#22222E] bg-[#16161F] px-4 py-3 transition-colors hover:border-[#323244]"
              >
                <div className="min-w-0">
                  <div className="font-medium text-[#F4F4F6]">{incident.title}</div>
                  <div className="mt-0.5 text-[12px] text-[#8E8E9E]">
                    {incident.serverHostname ?? incident.serverId} · {incident.detectedAtUtc}
                  </div>
                </div>
                <div className="flex items-center gap-2.5">
                  <SeverityBadge severity={incident.severity} />
                  <Button
                    variant="secondary"
                    onClick={() => { window.location.href = `/agents?incident=${encodeURIComponent(incident.id)}`; }}
                  >
                    View Incident
                  </Button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState title="No recent incidents" detail="No incidents have been reported by the backend." />
        )}
      </Panel>
    </div>
  );
}
