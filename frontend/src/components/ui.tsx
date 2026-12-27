import React, { useEffect, useRef } from 'react';
import gsap from 'gsap';
import { X } from 'lucide-react';
import type { AlertStatus, IPTag, Severity } from '../types/api';

export function formatBytes(bytes: number): string {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, idx)).toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function formatTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], { hour12: false });
}

const SEV_STYLES: Record<Severity, string> = {
  Critical: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  Low: 'bg-sky-500/15 text-sky-300 border-sky-500/35',
};

export const SeverityBadge: React.FC<{ severity: Severity | string }> = ({ severity }) => {
  const cls = SEV_STYLES[severity as Severity] || 'bg-slate-700/40 text-slate-300 border-slate-600/40';
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${cls}`}>
      {severity}
    </span>
  );
};

const STATUS_STYLES: Record<AlertStatus, string> = {
  New: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  Investigating: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  Resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  'False Positive': 'bg-slate-700/40 text-slate-400 border-slate-600/40',
};

export const StatusBadge: React.FC<{ status: AlertStatus | string }> = ({ status }) => {
  const cls = STATUS_STYLES[status as AlertStatus] || 'bg-slate-700/40 text-slate-300 border-slate-600/40';
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${cls}`}>
      {status}
    </span>
  );
};

export const SourceBadge: React.FC<{ source: string }> = ({ source }) => {
  const cls =
    source === 'Hybrid'
      ? 'bg-violet-500/15 text-violet-300 border-violet-500/30'
      : source === 'ML'
        ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30'
        : 'bg-teal-500/15 text-teal-300 border-teal-500/30';
  return (
    <span className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${cls}`}>
      {source}
    </span>
  );
};

export const IPTagBadge: React.FC<{ tag: IPTag | string }> = ({ tag }) => {
  if (tag === 'allowlist') {
    return <span className="rounded border border-emerald-500/30 bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">Allowlist</span>;
  }
  if (tag === 'watchlist') {
    return <span className="rounded border border-rose-500/30 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-medium text-rose-300">Watchlist</span>;
  }
  return <span className="text-[11px] text-slate-500">—</span>;
};

export const ProtoBadge: React.FC<{ protocol: string }> = ({ protocol }) => {
  const map: Record<string, string> = {
    TCP: 'bg-sky-500/15 text-sky-300 border-sky-500/25',
    UDP: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/25',
    ICMP: 'bg-amber-500/15 text-amber-300 border-amber-500/25',
    DNS: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/25',
    HTTP: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/25',
    TLS: 'bg-violet-500/15 text-violet-300 border-violet-500/25',
    ARP: 'bg-slate-600/30 text-slate-300 border-slate-500/30',
  };
  const cls = map[protocol] || 'bg-slate-700/40 text-slate-300 border-slate-600/30';
  return <span className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${cls}`}>{protocol}</span>;
};

export const KpiCard: React.FC<{
  label: string;
  value: string | number;
  sublabel?: string;
  accent?: 'cyan' | 'emerald' | 'rose' | 'amber' | 'violet' | 'sky';
  icon?: React.ReactNode;
}> = ({ label, value, sublabel, accent = 'cyan', icon }) => {
  const numRef = useRef<HTMLDivElement>(null);
  const accentMap = {
    cyan: 'text-cyan-400 border-cyan-500/20',
    emerald: 'text-emerald-400 border-emerald-500/20',
    rose: 'text-rose-400 border-rose-500/20',
    amber: 'text-amber-400 border-amber-500/20',
    violet: 'text-violet-400 border-violet-500/20',
    sky: 'text-sky-400 border-sky-500/20',
  };

  // Smooth GSAP numeric pulse on live value updates
  useEffect(() => {
    if (!numRef.current) return;
    gsap.fromTo(
      numRef.current,
      { y: 4, opacity: 0.72 },
      { y: 0, opacity: 1, duration: 0.35, ease: 'power2.out', overwrite: 'auto' }
    );
  }, [value]);

  return (
    <div className="gsap-kpi rounded-xl border border-slate-800/90 bg-slate-900/70 p-4 shadow-sm backdrop-blur-sm transition hover:border-cyan-500/40 hover:shadow-[0_0_24px_rgba(34,211,238,0.08)]">
      <div className="flex items-start justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</span>
        {icon && <div className={`rounded-lg border bg-slate-950/60 p-1.5 ${accentMap[accent]}`}>{icon}</div>}
      </div>
      <div ref={numRef} className="mt-2 font-mono text-2xl font-semibold text-slate-100">{value}</div>
      {sublabel && <div className="mt-1 text-xs text-slate-400">{sublabel}</div>}
    </div>
  );
};

export const Panel: React.FC<{
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}> = ({ title, subtitle, action, children, className = '' }) => (
  <div className={`gsap-panel rounded-xl border border-slate-800/90 bg-slate-900/65 p-4 backdrop-blur-sm ${className}`}>
    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
      <div>
        <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
        {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
      </div>
      {action}
    </div>
    {children}
  </div>
);

export const SlideOverDrawer: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}> = ({ open, onClose, title, subtitle, children }) => {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-slate-950/70 backdrop-blur-[2px]" onClick={onClose} />
      <div className="relative z-10 flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-[#0d1322] shadow-2xl">
        <div className="flex items-start justify-between border-b border-slate-800 px-5 py-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">{title}</h2>
            {subtitle && <p className="mt-0.5 font-mono text-xs text-slate-400">{subtitle}</p>}
          </div>
          <button
            onClick={onClose}
            className="rounded-lg border border-slate-800 p-1.5 text-slate-400 transition hover:border-slate-700 hover:bg-slate-800 hover:text-slate-100"
            aria-label="Close drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div data-lenis-prevent className="flex-1 overflow-y-auto px-5 py-4">{children}</div>
      </div>
    </div>
  );
};
