import React, { useEffect, useState } from 'react';
import { Activity, Copy, ShieldCheck, SlidersHorizontal } from 'lucide-react';
import type { DashboardSummary } from '../types/api';
import { KpiCard, Panel, SeverityBadge } from '../components/ui';

interface Props {
  summary: DashboardSummary | null;
  onSwitchPro: () => void;
}

export const LiteModePage: React.FC<Props> = ({ summary, onSwitchPro }) => {
  const [sensitivity, setSensitivity] = useState<'relaxed' | 'balanced' | 'strict'>('balanced');
  const [baselineEnabled, setBaselineEnabled] = useState(false);
  const [baselineInfo, setBaselineInfo] = useState<{ learned_ips: number; learned_ports: number; elapsed_hours: number } | null>(null);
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
    }).then((r) => r.json()).catch(() => null);
    if (res) setBaselineInfo(res);
  };

  const openAlerts = summary?.kpis?.open_alerts ?? 0;
  const criticalCount = summary?.severity_breakdown?.Critical ?? 0;
  const healthScore = Math.max(0, 100 - criticalCount * 18 - Math.max(0, openAlerts - criticalCount) * 5);
  const healthLabel = healthScore >= 85 ? 'Healthy' : healthScore >= 60 ? 'Needs Review' : 'At Risk';

  return (
    <div className="space-y-5">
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
          sublabel={`${criticalCount} critical`}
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
            <span>24h Baseline Learning ({baselineInfo?.learned_ips ?? 0} IPs)</span>
            <button
              onClick={toggleBaseline}
              className={`rounded px-2 py-0.5 font-semibold ${baselineEnabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-300'}`}
            >
              {baselineEnabled ? 'ON' : 'OFF'}
            </button>
          </div>
        </div>
      </div>

      <Panel
        title="Plain-English Alerts & Quick Block Commands"
        subtitle="Switch to SOC Pro in the top bar for Wireshark Deep Inspector, Hex Dump, and ML Insights"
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
                  <div className="mt-1 font-mono text-[11px] text-slate-400">Source: {a.src_ip} · Type: {a.alert_type}</div>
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

      <Panel title="Connected / Observed Devices" subtitle="Endpoints observed during monitoring">
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {(summary?.top_ips || []).map((ip) => (
            <div key={ip.ip} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
              <div>
                <div className="font-mono font-semibold text-slate-100">{ip.ip}</div>
                <div className="text-[11px] capitalize text-slate-500">{ip.ip_scope} · {ip.total_packets} packets</div>
              </div>
              <span className={`font-mono font-semibold ${ip.risk_score >= 70 ? 'text-rose-400' : ip.risk_score >= 40 ? 'text-amber-300' : 'text-emerald-400'}`}>
                {ip.risk_score.toFixed(0)}
              </span>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
};
