import React, { useEffect, useState, useCallback, useMemo } from 'react';
import { Monitor, Network, RefreshCw, Search, Server, Laptop } from 'lucide-react';
import { api, formatBytesMB, formatTime } from '../services/api';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  RiskScorePill,
  SeverityBadge,
  StatCard,
  StatusBadge,
} from '../components/ui';

export default function DevicesPage({ refreshKey }) {
  const [devices, setDevices] = useState([]);
  const [events, setEvents] = useState([]);
  const [selectedId, setSelectedId] = useState('');
  const [detail, setDetail] = useState(null);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    try {
      setError('');
      const [devRes, evRes] = await Promise.all([api.devices(), api.events({ limit: 50 })]);
      const list = devRes.devices || [];
      setDevices(list);
      setEvents(evRes.events || []);
      if (!selectedId && list.length > 0) {
        setSelectedId(list[0].id);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  useEffect(() => {
    if (!selectedId) return;
    api
      .deviceDetail(selectedId)
      .then((res) => setDetail(res))
      .catch(() => setDetail(null));
  }, [selectedId, refreshKey]);

  const filteredDevices = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return devices;
    return devices.filter(
      (d) =>
        d.id.toLowerCase().includes(q) ||
        d.ip_address.toLowerCase().includes(q) ||
        d.department.toLowerCase().includes(q) ||
        d.owner.toLowerCase().includes(q) ||
        d.device_type.toLowerCase().includes(q)
    );
  }, [devices, search]);

  const externalTargets = useMemo(() => {
    const map = new Map();
    events.forEach((ev) => {
      if (ev.external_ip_flag) {
        const existing = map.get(ev.dst_ip) || { ip: ev.dst_ip, count: 0, maxRisk: 0, devices: new Set() };
        existing.count += 1;
        existing.maxRisk = Math.max(existing.maxRisk, ev.risk_score || 0);
        existing.devices.add(ev.device_id);
        map.set(ev.dst_ip, existing);
      }
    });
    return Array.from(map.values()).slice(0, 4);
  }, [events]);

  if (loading && devices.length === 0) return <LoadingState label="Loading device inventory..." />;

  const avgTrust = devices.length
    ? Math.round(devices.reduce((acc, d) => acc + d.trust_score, 0) / devices.length)
    : 100;
  const quarantinedCount = devices.filter((d) => d.status === 'quarantined').length;
  const restrictedCount = devices.filter((d) => d.status === 'restricted').length;

  const deviceIcon = (type) => {
    if (type === 'Server' || type === 'Database' || type === 'Gateway') return Server;
    if (type === 'Laptop') return Laptop;
    return Monitor;
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Network & Devices"
        subtitle="Endpoint inventory, behavioural baselines, Zero-Trust scores, and network relationship topology."
        badge={
          <span className="rounded border border-[#26364B] bg-[#111C2E] px-2 py-0.5 font-mono text-[10px] text-slate-400">
            {devices.length} ENDPOINTS
          </span>
        }
        actions={
          <button
            onClick={load}
            className="inline-flex h-8 items-center gap-1.5 rounded border border-[#26364B] bg-[#111C2E] px-3 text-xs font-medium text-slate-200 hover:bg-[#16243A]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        }
      />

      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard title="Total Endpoints" value={devices.length} subtitle="Simulated corporate fleet" icon={Monitor} accent="blue" />
        <StatCard title="Fleet Trust Avg" value={`${avgTrust}%`} subtitle="Zero-Trust baseline" icon={Network} accent="emerald" />
        <StatCard title="Quarantined" value={quarantinedCount} subtitle="Isolated endpoints" icon={Server} accent={quarantinedCount > 0 ? 'rose' : 'emerald'} />
        <StatCard title="Restricted" value={restrictedCount} subtitle="Step-up auth active" icon={Laptop} accent="amber" />
      </div>

      {/* Network Relationship Visualization */}
      <div className="soc-panel rounded-md p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#26364B] pb-2.5">
          <div>
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Network Relationship Topology (Simulated)
            </h2>
            <p className="text-[11px] text-slate-400">
              Core gateway, internal endpoints, and observed external destinations. Click any node to inspect.
            </p>
          </div>
          <div className="flex items-center gap-3 text-[10px] font-mono text-slate-400">
            <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-emerald-400" /> Online</span>
            <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-amber-400" /> Restricted</span>
            <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-rose-400" /> Quarantined / External</span>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="soc-subpanel overflow-x-auto rounded p-3 lg:col-span-8">
            <svg viewBox="0 0 760 280" className="h-64 w-full min-w-[560px]">
              {/* Links from Core Gateway (380, 140) to internal devices */}
              {devices.slice(0, 10).map((dev, idx) => {
                const col = idx < 5 ? 95 : 485;
                const row = 32 + (idx % 5) * 54;
                const isSelected = dev.id === selectedId;
                const stroke =
                  dev.status === 'quarantined'
                    ? '#EF4444'
                    : dev.status === 'restricted'
                    ? '#F59E0B'
                    : isSelected
                    ? '#3B82F6'
                    : '#26364B';
                return (
                  <g key={`link-${dev.id}`}>
                    <line
                      x1={380}
                      y1={140}
                      x2={idx < 5 ? col + 125 : col}
                      y2={row + 16}
                      stroke={stroke}
                      strokeWidth={isSelected ? 1.75 : 1}
                      strokeDasharray={dev.status === 'quarantined' ? '4 3' : undefined}
                    />
                  </g>
                );
              })}

              {/* Links from Core Gateway to External IPs */}
              {externalTargets.map((ext, idx) => {
                const ey = 45 + idx * 60;
                return (
                  <g key={`ext-link-${ext.ip}`}>
                    <line x1={380} y1={140} x2={640} y2={ey + 14} stroke="#EF4444" strokeWidth={1} strokeDasharray="3 3" />
                  </g>
                );
              })}

              {/* Core Gateway Hub */}
              <rect x={315} y={118} width={130} height={44} rx={4} fill="#111C2E" stroke="#3B82F6" strokeWidth={1.5} />
              <text x={380} y={137} textAnchor="middle" fill="#F8FAFC" fontSize="11" fontWeight="600" fontFamily="Inter, sans-serif">
                CORP GATEWAY
              </text>
              <text x={380} y={152} textAnchor="middle" fill="#94A3B8" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
                10.0.0.1 / Zero-Trust
              </text>

              {/* Internal Devices */}
              {devices.slice(0, 10).map((dev, idx) => {
                const x = idx < 5 ? 15 : 485;
                const y = 16 + (idx % 5) * 54;
                const isSelected = dev.id === selectedId;
                const dotColor =
                  dev.status === 'quarantined' ? '#EF4444' : dev.status === 'restricted' ? '#F59E0B' : '#10B981';
                return (
                  <g key={dev.id} onClick={() => setSelectedId(dev.id)} className="cursor-pointer">
                    <rect
                      x={x}
                      y={y}
                      width={132}
                      height={36}
                      rx={4}
                      fill={isSelected ? '#16243A' : '#111C2E'}
                      stroke={isSelected ? '#3B82F6' : '#26364B'}
                      strokeWidth={isSelected ? 1.5 : 1}
                    />
                    <circle cx={x + 12} cy={y + 13} r={3.5} fill={dotColor} />
                    <text x={x + 22} y={y + 16} fill="#F8FAFC" fontSize="10" fontWeight="600" fontFamily="JetBrains Mono, monospace">
                      {dev.id.slice(0, 15)}
                    </text>
                    <text x={x + 22} y={y + 29} fill="#94A3B8" fontSize="9" fontFamily="JetBrains Mono, monospace">
                      {dev.ip_address} · {dev.trust_score}%
                    </text>
                  </g>
                );
              })}

              {/* External IPs */}
              {externalTargets.map((ext, idx) => {
                const y = 30 + idx * 60;
                return (
                  <g key={ext.ip}>
                    <rect x={638} y={y} width={112} height={32} rx={4} fill="#111C2E" stroke="#EF4444" strokeOpacity={0.5} />
                    <text x={694} y={y + 14} textAnchor="middle" fill="#FCA5A5" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
                      {ext.ip}
                    </text>
                    <text x={694} y={y + 26} textAnchor="middle" fill="#94A3B8" fontSize="8.5" fontFamily="JetBrains Mono, monospace">
                      EXT · Risk {ext.maxRisk}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          {/* Selected Device Inspector */}
          <div className="soc-subpanel rounded p-3.5 lg:col-span-4">
            {detail?.device ? (
              <div className="space-y-3">
                <div className="flex items-start justify-between border-b border-[#26364B] pb-2.5">
                  <div>
                    <p className="font-mono text-xs font-semibold text-white">{detail.device.id}</p>
                    <p className="font-mono text-[11px] text-slate-400">
                      {detail.device.ip_address} · {detail.device.hostname}
                    </p>
                  </div>
                  <StatusBadge status={detail.device.status} />
                </div>

                <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                  <div className="rounded border border-[#26364B] bg-[#111C2E] p-2">
                    <span className="block text-[10px] text-slate-500">Department / Owner</span>
                    <span className="text-slate-100">{detail.device.department} ({detail.device.owner})</span>
                  </div>
                  <div className="rounded border border-[#26364B] bg-[#111C2E] p-2">
                    <span className="block text-[10px] text-slate-500">Trust Score</span>
                    <span className="text-white">{detail.device.trust_score}%</span>
                  </div>
                  <div className="rounded border border-[#26364B] bg-[#111C2E] p-2">
                    <span className="block text-[10px] text-slate-500">Baseline Outbound</span>
                    <span className="text-slate-100">{detail.device.baseline_bytes_out} MB</span>
                  </div>
                  <div className="rounded border border-[#26364B] bg-[#111C2E] p-2">
                    <span className="block text-[10px] text-slate-500">Baseline Conn/min</span>
                    <span className="text-slate-100">{detail.device.baseline_conn_freq}/m</span>
                  </div>
                </div>

                <div>
                  <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Recent Flows ({detail.events?.length || 0})
                  </p>
                  <div className="max-h-28 space-y-1 overflow-y-auto">
                    {(detail.events || []).slice(0, 4).map((ev) => (
                      <div key={ev.id} className="flex items-center justify-between rounded border border-[#26364B] bg-[#111C2E] px-2 py-1 text-[11px]">
                        <span className="font-mono text-slate-300">
                          {formatTime(ev.timestamp)} · {ev.dst_ip}
                        </span>
                        <RiskScorePill score={ev.risk_score} />
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              <EmptyState icon={Monitor} title="Select a device" />
            )}
          </div>
        </div>
      </div>

      {/* Device Inventory Table */}
      <div className="soc-panel rounded-md p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">Device Inventory & Baselines</h2>
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search device, IP, owner..."
              className="h-7 w-56 rounded border border-[#26364B] bg-[#0B1220] pl-8 pr-2.5 text-xs text-slate-100 placeholder-slate-500 focus:border-[#3B82F6] focus:outline-none"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#26364B] text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                <th className="pb-2 pr-3">Device</th>
                <th className="pb-2 pr-3">IP Address</th>
                <th className="pb-2 pr-3">Type</th>
                <th className="pb-2 pr-3">Department</th>
                <th className="pb-2 pr-3">Baseline Out</th>
                <th className="pb-2 pr-3">Observed Out</th>
                <th className="pb-2 pr-3">Alerts</th>
                <th className="pb-2 pr-3">Trust</th>
                <th className="pb-2 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#26364B]/70">
              {filteredDevices.map((dev) => {
                const Icon = deviceIcon(dev.device_type);
                const selected = selectedId === dev.id;
                return (
                  <tr
                    key={dev.id}
                    onClick={() => setSelectedId(dev.id)}
                    className={`cursor-pointer transition-colors ${selected ? 'bg-[#16243A]' : 'hover:bg-[#16243A]/60'}`}
                  >
                    <td className="py-2 pr-3">
                      <span className="inline-flex items-center gap-2 font-mono font-medium text-white">
                        <Icon className="h-3.5 w-3.5 text-[#3B82F6]" />
                        {dev.id}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-300">{dev.ip_address}</td>
                    <td className="py-2 pr-3 text-slate-300">{dev.device_type}</td>
                    <td className="py-2 pr-3 text-slate-400">{dev.department}</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">{dev.baseline_bytes_out} MB</td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-slate-200">{formatBytesMB(dev.total_bytes_out)}</td>
                    <td className="py-2 pr-3 font-mono text-[11px]">
                      <span className={dev.alert_count > 0 ? 'text-rose-300' : 'text-slate-500'}>{dev.alert_count}</span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-white">{dev.trust_score}%</td>
                    <td className="py-2 text-right">
                      <StatusBadge status={dev.status} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
