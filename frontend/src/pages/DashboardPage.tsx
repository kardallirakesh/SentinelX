import { useMemo, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, RefreshCw } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, Legend, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { API_BASE_URL, apiRequest } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Button, EmptyState, Panel, SeverityBadge } from '../components/common';
import type { Incident, MetricSeries, Paginated, SecurityEvent, Server } from '../types/contracts';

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

  const events = eventsQuery.data?.items ?? [];
  const incidents = incidentsQuery.data?.items ?? [];
  const servers = serversQuery.data ?? [];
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

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Security Dashboard</h1>
          <p className="text-sm text-[#8B98AD]">Real-time operational telemetry</p>
        </div>
        <div className="flex gap-2">
          <Button variant="secondary" onClick={() => void refresh()}><RefreshCw className="h-4 w-4" />Refresh</Button>
          <Button variant="warning" onClick={() => setPaused((value) => !value)}>{paused ? 'Resume Live' : 'Pause Live'}</Button>
          <Button variant="secondary" onClick={exportCsv} disabled={!filteredEvents.length} disabledReason="No filtered events to export"><Download className="h-4 w-4" />Export CSV</Button>
        </div>
      </div>

      {hasError && (
        <div className="rounded-[8px] border border-[#F43F5E] bg-[#F43F5E12] px-4 py-3 text-sm text-[#FB7185]" role="alert">
          Backend data unavailable. Confirm FastAPI is running at {API_BASE_URL}.
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
        {[
          ['Servers', `${statusCounts.online} online / ${statusCounts.stale} stale / ${statusCounts.offline} offline`],
          ['Total events', eventsQuery.data?.total ?? '—'],
          ['Active incidents', incidents.filter((incident) => incident.status !== 'closed').length || '—'],
          ['Highest risk', incidents.length ? Math.max(...incidents.map((incident) => incident.riskScore)) : '—'],
          ['Blocked IPs', 'Not available'],
          ['Verified actions', 'Not available'],
        ].map(([label, value]) => (
          <section key={label} className="rounded-[8px] border border-[#1F2B45] bg-[#0D1424] p-4">
            <p className="text-xs text-[#8B98AD]">{label}</p>
            <p className="mt-2 font-mono text-lg">{value}</p>
          </section>
        ))}
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="CPU and RAM" unit="%" updatedAt={paused ? 'Paused' : 'Live'}>
          {metricsQuery.isLoading ? <EmptyState title="Loading metrics" detail="Waiting for backend metrics." /> :
            metricSeries?.cpu.length || metricSeries?.ram.length ? (
              <div className="h-64">
                <ResponsiveContainer>
                  <LineChart data={metricSeries.cpu.map((point, index) => ({ time: point.timestampUtc, cpu: point.value, ram: metricSeries.ram[index]?.value }))}>
                    <CartesianGrid stroke="#1F2B45" />
                    <XAxis dataKey="time" hide />
                    <YAxis domain={[0, 100]} stroke="#8B98AD" />
                    <Tooltip contentStyle={{ background: '#141D31', border: '#1F2B45' }} />
                    <Legend />
                    <Line dataKey="cpu" stroke="#22D3EE" dot={false} />
                    <Line dataKey="ram" stroke="#A78BFA" dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            ) : <EmptyState title="No metric history" detail="Metric history has not been reported." />}
        </Panel>
        <Panel title="Network" unit="bytes/s" updatedAt={paused ? 'Paused' : 'Live'}>
          {metricSeries?.networkDownload.length || metricSeries?.networkUpload.length ? (
            <div className="h-64">
              <ResponsiveContainer>
                <AreaChart data={metricSeries.networkDownload.map((point, index) => ({ time: point.timestampUtc, download: point.value, upload: metricSeries.networkUpload[index]?.value ?? 0 }))}>
                  <CartesianGrid stroke="#1F2B45" />
                  <XAxis dataKey="time" hide />
                  <YAxis stroke="#8B98AD" />
                  <Tooltip contentStyle={{ background: '#141D31', border: '#1F2B45' }} />
                  <Area dataKey="download" stroke="#22D3EE" fill="#22D3EE22" />
                  <Area dataKey="upload" stroke="#A78BFA" fill="#A78BFA22" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : <EmptyState title="No network history" detail="Network history has not been reported." />}
        </Panel>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="SSH logins">
          {metricSeries?.sshFailed.length || metricSeries?.sshSuccessful.length ? (
            <div className="h-64">
              <ResponsiveContainer>
                <LineChart data={metricSeries.sshFailed.map((point, index) => ({ time: point.timestampUtc, failed: point.value, successful: metricSeries.sshSuccessful[index]?.value ?? 0 }))}>
                  <CartesianGrid stroke="#1F2B45" />
                  <XAxis dataKey="time" hide />
                  <YAxis stroke="#8B98AD" />
                  <Tooltip contentStyle={{ background: '#141D31', border: '#1F2B45' }} />
                  <Line dataKey="failed" stroke="#F43F5E" dot={false} />
                  <Line dataKey="successful" stroke="#34D399" dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : <EmptyState title="No SSH history" detail="Failed and successful login history has not been reported." />}
        </Panel>
        <Panel title="Incidents by severity">
          {incidents.length ? (
            <div className="h-64">
              <ResponsiveContainer>
                <PieChart>
                  <Pie data={(['critical', 'high', 'medium', 'low', 'informational'] as const).map((severity) => ({ name: severity, value: incidents.filter((incident) => incident.severity === severity).length }))} dataKey="value" nameKey="name" fill="#22D3EE" />
                  <Tooltip contentStyle={{ background: '#141D31', border: '#1F2B45' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : <EmptyState title="No incidents" detail="No incident severity data is currently available." />}
        </Panel>
      </div>

      <Panel title="Live events" actions={
        <Button variant="ghost" onClick={clearFilters}>Clear Filters</Button>
      }>
        <div className="mb-3 grid gap-2 md:grid-cols-3">
          <input value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)} placeholder="Filter type" className="h-9 rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3 text-sm" />
          <input value={sourceFilter} onChange={(event) => setSourceFilter(event.target.value)} placeholder="Filter source IP" className="h-9 rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3 text-sm" />
          <select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)} className="h-9 rounded-[6px] border border-[#1F2B45] bg-[#141D31] px-3 text-sm">
            <option value="">All severities</option>
            <option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="informational">Informational</option>
          </select>
        </div>
        {eventsQuery.isLoading ? <EmptyState title="Loading events" detail="Waiting for the event stream." /> :
          filteredEvents.length ? (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-[#1F2B45] text-xs text-[#8B98AD]">
                    <tr><th className="px-2 py-3">Time</th><th>Type</th><th>Source IP</th><th>User</th><th>Server</th><th>Severity</th><th>Message</th></tr>
                  </thead>
                  <tbody className="font-mono text-xs">
                    {filteredEvents.map((event) => (
                      <tr key={event.id} className="border-b border-[#1F2B45]/60">
                        <td className="px-2 py-3">{event.timestampUtc}</td><td>{event.type}</td><td>{event.sourceIp ?? '—'}</td><td>{event.username ?? '—'}</td><td>{event.serverHostname ?? event.serverId}</td>
                        <td><SeverityBadge severity={event.severity} /></td><td className="max-w-md truncate">{event.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-3 flex justify-end gap-2">
                <Button variant="secondary" disabled={page <= 1} disabledReason="This is the first page" onClick={() => setPage((value) => value - 1)}>Previous</Button>
                <Button variant="secondary" disabled={(eventsQuery.data?.pageSize ?? 25) * page >= (eventsQuery.data?.total ?? 0)} disabledReason="This is the last page" onClick={() => setPage((value) => value + 1)}>Next</Button>
              </div>
            </>
          ) : <EmptyState title="No events" detail="No security events match the current filters." />}
      </Panel>

      <Panel title="Recent threats">
        {incidents.length ? (
          <div className="space-y-2">
            {incidents.slice(0, 10).map((incident) => (
              <div key={incident.id} className="flex items-center justify-between gap-3 rounded-[6px] border border-[#1F2B45] px-3 py-3">
                <div><div className="font-medium">{incident.title}</div><div className="mt-1 text-xs text-[#8B98AD]">{incident.serverHostname ?? incident.serverId} · {incident.detectedAtUtc}</div></div>
                <div className="flex items-center gap-2"><SeverityBadge severity={incident.severity} /><Button variant="secondary" onClick={() => { window.location.href = `/agents?incident=${encodeURIComponent(incident.id)}`; }}>View Incident</Button></div>
              </div>
            ))}
          </div>
        ) : <EmptyState title="No recent incidents" detail="No incidents have been reported by the backend." />}
      </Panel>
    </div>
  );
}
