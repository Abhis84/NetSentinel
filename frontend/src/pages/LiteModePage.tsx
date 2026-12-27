import React, { useEffect, useState } from 'react';
import { Activity, Copy, KeyRound, Lock, Play, ShieldCheck, SlidersHorizontal, Unlock } from 'lucide-react';
import type { DashboardSummary } from '../types/api';
import { KpiCard, Panel, SeverityBadge } from '../components/ui';

interface Props {
  summary: DashboardSummary | null;
  tier: 'home' | 'guided';
  onSwitchPro: () => void;
  onOpenDecryptHelper: () => void;
  onOpenFilter: (expr: string) => void;
  onStartDemo: () => void;
  hasTlsKey: boolean;
}

const PLAIN_ENGLISH_FILTERS = [
  { label: 'Failed DNS', desc: 'Domains that did not resolve', expr: 'dns.flags.rcode == 3' },
  { label: 'Unencrypted HTTP', desc: 'Plaintext web requests', expr: 'http.request' },
  { label: 'Suspicious Scans', desc: 'SYN-only probes', expr: 'tcp.flags.syn == 1 && tcp.flags.ack == 0' },
  { label: 'Encrypted HTTPS', desc: 'TLS handshakes & data', expr: 'tls' },
  { label: 'Connection Resets', desc: 'Aborted / blocked TCP', expr: 'tcp.flags.reset == 1' },
  { label: 'ICMP / Pings', desc: 'Echo requests & floods', expr: 'icmp' },
];

export const LiteModePage: React.FC<Props> = ({
  summary,
  tier,
  onSwitchPro,
  onOpenDecryptHelper,
  onOpenFilter,
  onStartDemo,
  hasTlsKey,
}) => {
  const [sensitivity, setSensitivity] = useState<'relaxed' | 'balanced' | 'strict'>('balanced');
  const [baselineEnabled, setBaselineEnabled] = useState(false);
  const [baselineInfo, setBaselineInfo] = useState<{ learned_ips: number; learned_ports: number; elapsed_hours: number } | null>(null);
  const [assets, setAssets] = useState<Array<{ ip: string; mac: string | null; vendor: string; hostname: string | null; is_new: boolean }>>([]);
  const [copiedIp, setCopiedIp] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/intel/stats')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d?.baseline) {
          setSensitivity(d.baseline.sensitivity || 'balanced');
          setBaselineEnabled(Boolean(d.baseline.enabled));
          setBaselineInfo(d.baseline);
        }
      })
      .catch(() => {});
    fetch('/api/intel/assets')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => setAssets(d?.items || []))
      .catch(() => {});
  }, []);

  const updateSensitivity = async (lv: 'relaxed' | 'balanced' | 'strict') => {
    setSensitivity(lv);
    await fetch('/api/intel/baseline/sensitivity', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sensitivity: lv }),
    }).catch(() => {});
  };

  const toggleBaseline = async () => {
    const next = !baselineEnabled;
    setBaselineEnabled(next);
    const res = await fetch('/api/intel/baseline/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: next }),
    })
      .then((r) => r.json())
      .catch(() => null);
    if (res) setBaselineInfo(res);
  };

  const openAlerts = summary?.kpis?.open_alerts ?? 0;
  const criticalCount = summary?.severity_breakdown?.Critical ?? 0;
  const healthScore = Math.max(0, 100 - criticalCount * 18 - Math.max(0, openAlerts - criticalCount) * 5);
  const healthLabel = healthScore >= 85 ? 'Healthy' : healthScore >= 60 ? 'Needs Review' : 'At Risk';

  // Map IP -> vendor from discovered assets
  const vendorByIp = new Map(assets.map((a) => [a.ip, a.vendor]));

  return (
    <div className="space-y-5">
      {/* Top KPI Row */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <KpiCard
          label="Network Health"
          value={`${healthScore}/100`}
          sublabel={healthLabel}
          accent={healthScore >= 85 ? 'emerald' : healthScore >= 60 ? 'amber' : 'rose'}
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        <KpiCard
          label="Active Issues"
          value={openAlerts}
          sublabel={`${criticalCount} critical · ${summary?.kpis?.total_packets?.toLocaleString() ?? 0} pkts`}
          accent={openAlerts > 0 ? 'rose' : 'emerald'}
          icon={<Activity className="h-4 w-4" />}
        />
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>Sensitivity</span>
            <SlidersHorizontal className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 flex gap-1.5">
            {(['relaxed', 'balanced', 'strict'] as const).map((lv) => (
              <button
                key={lv}
                onClick={() => updateSensitivity(lv)}
                className={`flex-1 rounded-lg border py-1.5 text-xs font-medium capitalize transition ${
                  sensitivity === lv
                    ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200'
                    : 'border-slate-700 bg-slate-950 text-slate-400 hover:text-slate-100'
                }`}
              >
                {lv}
              </button>
            ))}
          </div>
          <div className="mt-2.5 flex items-center justify-between text-[11px] text-slate-400">
            <span>Learn My Network (24h) · {baselineInfo?.learned_ips ?? 0} IPs</span>
            <button
              onClick={toggleBaseline}
              className={`rounded px-2 py-0.5 font-semibold ${baselineEnabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-300'}`}
            >
              {baselineEnabled ? 'ON' : 'OFF'}
            </button>
          </div>
        </div>
      </div>

      {/* Guided Lab Quick Filter Chips + Decryption Helper */}
      {tier === 'guided' && (
        <Panel
          title="Guided Lab — Plain-English Packet Filters"
          subtitle="Click any chip to open filtered packets directly in the Deep Inspector"
          action={
            <div className="flex flex-wrap gap-2">
              <button
                onClick={onOpenDecryptHelper}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium ${
                  hasTlsKey
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                    : 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                }`}
              >
                {hasTlsKey ? <Unlock className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />}
                {hasTlsKey ? 'TLS Decrypted' : 'Decrypt Helper (Key Missing)'}
              </button>
              <button
                onClick={onStartDemo}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-2.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                <Play className="h-3.5 w-3.5" /> Demo Capture
              </button>
            </div>
          }
        >
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {PLAIN_ENGLISH_FILTERS.map((f) => (
              <button
                key={f.label}
                onClick={() => onOpenFilter(f.expr)}
                className="flex flex-col items-start rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-left transition hover:border-cyan-500/45 hover:bg-slate-900"
              >
                <span className="text-xs font-semibold text-cyan-200">{f.label}</span>
                <span className="mt-0.5 text-[11px] text-slate-400">{f.desc}</span>
                <code className="mt-1.5 font-mono text-[10px] text-slate-500">{f.expr}</code>
              </button>
            ))}
          </div>
        </Panel>
      )}

      {/* Alerts */}
      <Panel
        title="Plain-English Alerts & Quick Block Commands"
        subtitle="Switch to SOC Pro in the top bar for full Wireshark tooling, Lua plugins, and ML Insights"
        action={
          <button onClick={onSwitchPro} className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25">
            Open SOC Pro →
          </button>
        }
      >
        <div className="space-y-2.5">
          {(summary?.recent_alerts || []).map((a) => {
            const cmd = `sudo ufw deny from ${a.src_ip} to any`;
            return (
              <div key={a.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs">
                <div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={a.severity} />
                    <span className="font-semibold text-slate-100">{a.title}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-400">
                    Source: {a.src_ip} · Type: {a.alert_type}
                  </div>
                </div>
                {!a.src_ip.includes('/') && (
                  <button
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(cmd);
                        setCopiedIp(a.src_ip);
                        window.setTimeout(() => setCopiedIp(null), 1500);
                      } catch {
                        // ignore
                      }
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-200 hover:border-cyan-500"
                  >
                    <Copy className="h-3 w-3" /> {copiedIp === a.src_ip ? 'Copied!' : 'Copy Block Cmd'}
                  </button>
                )}
              </div>
            );
          })}
          {!(summary?.recent_alerts?.length) && (
            <div className="py-8 text-center text-xs text-slate-500">All quiet — no active security alerts detected.</div>
          )}
        </div>
      </Panel>

      {/* Connected Devices with Vendor Labels */}
      <Panel title="Connected Devices (with Vendor Labels)" subtitle="Passively discovered hosts & MAC OUI vendor tags">
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {(summary?.top_ips || []).map((ip) => {
            const vendor = vendorByIp.get(ip.ip) || (ip.ip_scope === 'private' ? 'Local Host' : 'External Host');
            return (
              <div key={ip.ip} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
                <div>
                  <div className="font-mono font-semibold text-slate-100">{ip.ip}</div>
                  <div className="text-[11px] text-slate-400">
                    <span className="text-cyan-300/90">{vendor}</span> · {ip.total_packets} pkts
                  </div>
                </div>
                <span className={`font-mono font-semibold ${ip.risk_score >= 70 ? 'text-rose-400' : ip.risk_score >= 40 ? 'text-amber-300' : 'text-emerald-400'}`}>
                  {ip.risk_score.toFixed(0)}
                </span>
              </div>
            );
          })}
          {!(summary?.top_ips?.length) && (
            <div className="col-span-full py-6 text-center text-xs text-slate-500">
              No devices seen yet — start live capture or Demo Mode to discover your network.
            </div>
          )}
        </div>
      </Panel>
    </div>
  );
};
