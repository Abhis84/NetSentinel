import React, { useLayoutEffect, useRef } from 'react';
import gsap from 'gsap';
import {
  Activity,
  AlertTriangle,
  Cpu,
  Network,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { NetworkTopology3D } from '../components/NetworkTopology3D';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Line,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { DashboardSummary, ProtocolDistribution } from '../types/api';
import {
  formatBytes,
  formatTime,
  IPTagBadge,
  KpiCard,
  Panel,
  SeverityBadge,
  SourceBadge,
  StatusBadge,
} from '../components/ui';

const PROTO_COLORS: Record<string, string> = {
  TCP: '#38bdf8',
  UDP: '#818cf8',
  ICMP: '#fbbf24',
  DNS: '#34d399',
  HTTP: '#22d3ee',
  TLS: '#a78bfa',
  ARP: '#94a3b8',
  Other: '#64748b',
};

interface Props {
  summary: DashboardSummary | null;
  protocols: ProtocolDistribution | null;
  onNavigate: (page: string) => void;
  onStartLive: () => void;
  liveReady: boolean;
  defaultInterface: string | null;
}

export const OverviewPage: React.FC<Props> = ({
  summary,
  protocols,
  onNavigate,
  onStartLive,
  liveReady,
  defaultInterface,
}) => {
  const k = summary?.kpis;
  const sev = summary?.severity_breakdown;
  const activeProtos = (protocols?.breakdown || []).filter((p) => p.packets > 0);
  const mlBadge = summary?.ml_badge;
  const rootRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const prefersReduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced || !rootRef.current) return;
    const ctx = gsap.context(() => {
      gsap.from('.gsap-hero', { y: 18, opacity: 0, duration: 0.65, ease: 'power3.out' });
      gsap.from('.gsap-kpi', {
        y: 16,
        opacity: 0,
        duration: 0.5,
        stagger: 0.055,
        delay: 0.08,
        ease: 'power2.out',
        clearProps: 'transform',
      });
      gsap.from('.gsap-panel', {
        y: 20,
        opacity: 0,
        duration: 0.55,
        stagger: 0.07,
        delay: 0.16,
        ease: 'power2.out',
        clearProps: 'transform',
      });
    }, rootRef);
    return () => ctx.revert();
  }, []);

  return (
    <div ref={rootRef} className="space-y-5">
      {/* Three.js Interactive 3D Network Threat Topology */}
      <div className="gsap-hero" data-scroll data-scroll-speed="0.06">
        <NetworkTopology3D
          ips={summary?.top_ips || []}
          liveRunning={Boolean(summary?.live_state?.running || summary?.replay_state?.running)}
          totalPackets={k?.total_packets ?? 0}
          totalAlerts={k?.total_alerts ?? 0}
        />
      </div>
      {mlBadge && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-2.5 text-xs ${
            mlBadge.is_synthetic
              ? 'border-amber-500/30 bg-amber-500/10 text-amber-200'
              : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
          }`}
        >
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 shrink-0" />
            <span>
              <strong>{mlBadge.is_synthetic ? 'Synthetic Bootstrap Model' : 'External Dataset Model'}</strong>
              {' · '}Source: <code className="font-mono">{mlBadge.dataset_source}</code>
              {' · '}Macro-F1: <code className="font-mono">{(mlBadge.rf_f1_macro * 100).toFixed(1)}%</code>
              {mlBadge.is_synthetic && ' (Pipeline verification only — not a real-world benchmark)'}
            </span>
          </div>
          <button
            onClick={() => onNavigate('ml')}
            className="rounded-lg border border-current/30 px-2.5 py-1 text-[11px] font-medium hover:bg-white/10"
          >
            Inspect Model
          </button>
        </div>
      )}

      {k && k.total_packets === 0 && (
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-5 py-4">
          <div>
            <h3 className="text-sm font-semibold text-emerald-100">Ready for Real-Time Monitoring</h3>
            <p className="mt-0.5 text-xs text-emerald-200/80">
              {liveReady
                ? `Start passive real-time capture on ${defaultInterface || 'your active interface'} via TShark/dumpcap to inspect live packets, flows, alerts, and IP risk scores.`
                : 'Live capture needs dumpcap/wireshark permissions on this host. You can still analyze real captures in PCAP Lab.'}
            </p>
          </div>
          <div className="flex gap-2">
            <button
              onClick={onStartLive}
              disabled={!liveReady}
              className="rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-45"
            >
              {defaultInterface ? `Start Live Capture (${defaultInterface})` : 'Start Live Capture'}
            </button>
            <button
              onClick={() => onNavigate('pcap')}
              className="rounded-lg border border-emerald-400/40 px-3.5 py-2 text-xs font-medium text-emerald-100 transition hover:bg-emerald-500/20"
            >
              PCAP Lab
            </button>
          </div>
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6">
        <KpiCard
          label="Packets Analyzed"
          value={(k?.total_packets ?? 0).toLocaleString()}
          sublabel={formatBytes(k?.total_bytes ?? 0)}
          accent="cyan"
          icon={<Network className="h-4 w-4" />}
        />
        <KpiCard
          label="Flows Extracted"
          value={(k?.total_flows ?? 0).toLocaleString()}
          sublabel={`${k?.sessions_count ?? 0} session(s)`}
          accent="sky"
          icon={<Activity className="h-4 w-4" />}
        />
        <KpiCard
          label="Open Alerts"
          value={k?.open_alerts ?? 0}
          sublabel={`${k?.total_alerts ?? 0} total alerts`}
          accent="rose"
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <KpiCard
          label="Suspicious IPs"
          value={k?.suspicious_ips ?? 0}
          sublabel="Risk score ≥ 40"
          accent="amber"
          icon={<AlertTriangle className="h-4 w-4" />}
        />
        <KpiCard
          label="Avg Risk Score"
          value={`${(k?.avg_risk_score ?? 0).toFixed(1)}`}
          sublabel="Scale 0–100"
          accent="violet"
          icon={<ShieldAlert className="h-4 w-4" />}
        />
        <KpiCard
          label="AI Anomaly Rate"
          value={`${(k?.anomaly_rate_pct ?? 0).toFixed(1)}%`}
          sublabel="IF score ≥ 0.62"
          accent="emerald"
          icon={<Sparkles className="h-4 w-4" />}
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel
          title="Traffic & Alert Timeline"
          subtitle="5-second bucketed packets and triggered alerts"
          className="lg:col-span-2"
        >
          <div className="h-72 w-full">
            {(summary?.timeline?.length ?? 0) > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={summary?.timeline || []} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <defs>
                    <linearGradient id="pktGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 11 }} />
                  <YAxis yAxisId="left" stroke="#64748b" tick={{ fontSize: 11 }} />
                  <YAxis yAxisId="right" orientation="right" stroke="#fb7185" tick={{ fontSize: 11 }} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    yAxisId="left"
                    type="monotone"
                    dataKey="packets"
                    name="Packets"
                    stroke="#22d3ee"
                    strokeWidth={2}
                    fill="url(#pktGrad)"
                  />
                  <Line
                    yAxisId="right"
                    type="monotone"
                    dataKey="alerts"
                    name="Alerts"
                    stroke="#fb7185"
                    strokeWidth={2}
                    dot={{ r: 3 }}
                  />
                </ComposedChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-slate-500">
                Waiting for traffic windows…
              </div>
            )}
          </div>
        </Panel>

        <Panel title="Protocol Distribution" subtitle="Packet share across captured layers">
          <div className="h-48 w-full">
            {activeProtos.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={activeProtos}
                    dataKey="packets"
                    nameKey="protocol"
                    cx="50%"
                    cy="50%"
                    innerRadius={48}
                    outerRadius={76}
                    paddingAngle={2}
                  >
                    {activeProtos.map((entry) => (
                      <Cell key={entry.protocol} fill={PROTO_COLORS[entry.protocol] || '#64748b'} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-slate-500">No protocol data yet</div>
            )}
          </div>
          <div className="mt-2 grid grid-cols-2 gap-1.5 text-xs">
            {(protocols?.breakdown || []).slice(0, 8).map((p) => (
              <div key={p.protocol} className="flex items-center justify-between rounded bg-slate-950/50 px-2 py-1">
                <span className="flex items-center gap-1.5 font-mono text-slate-300">
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: PROTO_COLORS[p.protocol] || '#64748b' }}
                  />
                  {p.protocol}
                </span>
                <span className="font-mono text-slate-400">{p.packet_pct.toFixed(1)}%</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* Severity Strip + Protocol Trend */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel title="Alert Severity Breakdown" subtitle="Unified Rule + ML alert distribution">
          <div className="space-y-3 pt-1">
            {(['Critical', 'High', 'Medium', 'Low'] as const).map((level) => {
              const count = sev?.[level] ?? 0;
              const total = Math.max(k?.total_alerts ?? 0, 1);
              const pct = Math.round((count / total) * 100);
              const barColor =
                level === 'Critical'
                  ? 'bg-rose-500'
                  : level === 'High'
                    ? 'bg-orange-500'
                    : level === 'Medium'
                      ? 'bg-amber-400'
                      : 'bg-sky-400';
              return (
                <div key={level}>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <SeverityBadge severity={level} />
                    <span className="font-mono text-slate-300">
                      {count} <span className="text-slate-500">({pct}%)</span>
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div className={`h-full rounded-full transition-all ${barColor}`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>

        <Panel title="Protocol Volume Trend" subtitle="Stacked packets per 5-second window" className="lg:col-span-2">
          <div className="h-52 w-full">
            {(protocols?.trend?.length ?? 0) > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={protocols?.trend || []} margin={{ top: 6, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 11 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '12px',
                    }}
                  />
                  {['TCP', 'UDP', 'ICMP', 'DNS', 'HTTP', 'TLS'].map((proto) => (
                    <Area
                      key={proto}
                      type="monotone"
                      dataKey={proto}
                      stackId="1"
                      stroke={PROTO_COLORS[proto]}
                      fill={PROTO_COLORS[proto]}
                      fillOpacity={0.28}
                    />
                  ))}
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-slate-500">No trend data yet</div>
            )}
          </div>
        </Panel>
      </div>

      {/* Bottom Tables */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel
          title="Recent High-Priority Alerts"
          action={
            <button onClick={() => onNavigate('alerts')} className="text-xs font-medium text-cyan-400 hover:text-cyan-300">
              View All →
            </button>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-2 font-medium">Severity</th>
                  <th className="py-2 pr-2 font-medium">Type</th>
                  <th className="py-2 pr-2 font-medium">Source IP</th>
                  <th className="py-2 pr-2 font-medium">Engine</th>
                  <th className="py-2 pr-2 font-medium">Status</th>
                  <th className="py-2 font-medium">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {(summary?.recent_alerts || []).map((a) => (
                  <tr key={a.id} className="hover:bg-slate-800/40">
                    <td className="py-2 pr-2"><SeverityBadge severity={a.severity} /></td>
                    <td className="py-2 pr-2 font-medium text-slate-200">{a.alert_type}</td>
                    <td className="py-2 pr-2 font-mono text-slate-300">{a.src_ip}</td>
                    <td className="py-2 pr-2"><SourceBadge source={a.detection_source} /></td>
                    <td className="py-2 pr-2"><StatusBadge status={a.status} /></td>
                    <td className="py-2 font-mono text-slate-400">{formatTime(a.timestamp)}</td>
                  </tr>
                ))}
                {(summary?.recent_alerts?.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      No alerts generated yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel
          title="Top Suspicious IPs"
          action={
            <button onClick={() => onNavigate('ips')} className="text-xs font-medium text-cyan-400 hover:text-cyan-300">
              Manage Risk Table →
            </button>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-2 font-medium">IP Address</th>
                  <th className="py-2 pr-2 font-medium">Scope</th>
                  <th className="py-2 pr-2 font-medium">Risk Score</th>
                  <th className="py-2 pr-2 font-medium">Alerts</th>
                  <th className="py-2 font-medium">Tag</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {(summary?.top_ips || []).map((ip) => (
                  <tr key={ip.ip} className="hover:bg-slate-800/40">
                    <td className="py-2 pr-2 font-mono text-slate-200">{ip.ip}</td>
                    <td className="py-2 pr-2 text-slate-400">{ip.ip_scope}</td>
                    <td className="py-2 pr-2">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-20 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full rounded-full ${
                              ip.risk_score >= 70 ? 'bg-rose-500' : ip.risk_score >= 40 ? 'bg-amber-400' : 'bg-emerald-400'
                            }`}
                            style={{ width: `${Math.min(100, ip.risk_score)}%` }}
                          />
                        </div>
                        <span className="font-mono text-slate-300">{ip.risk_score.toFixed(1)}</span>
                      </div>
                    </td>
                    <td className="py-2 pr-2 font-mono text-slate-300">{ip.alert_count}</td>
                    <td className="py-2"><IPTagBadge tag={ip.tag} /></td>
                  </tr>
                ))}
                {(summary?.top_ips?.length ?? 0) === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-500">
                      No IP profiles recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>
    </div>
  );
};
