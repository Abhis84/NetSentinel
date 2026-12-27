import React, { useEffect, useState } from 'react';
import { CheckCircle2, Copy, Play, Radio, Shield, Terminal, X } from 'lucide-react';
import { api } from '../api/client';
import type { HealthStatus, InterfaceInfo } from '../types/api';

interface Props {
  open: boolean;
  onClose: () => void;
  onStartLive: (iface: string) => void;
  onStartDemo: () => void;
}

export const OnboardingWizard: React.FC<Props> = ({ open, onClose, onStartLive, onStartDemo }) => {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [ifaceInfo, setIfaceInfo] = useState<InterfaceInfo | null>(null);
  const [chosenIface, setChosenIface] = useState<string>('');
  const [copied, setCopied] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    api.health().then(setHealth).catch(() => {});
    api
      .interfaces()
      .then((info) => {
        setIfaceInfo(info);
        // Auto-select most active/default real interface (prefers wlan*/eth*/en*)
        setChosenIface(info.default_interface || info.interfaces[0]?.name || '');
      })
      .catch(() => {});
  }, [open]);

  if (!open) return null;

  const finish = () => {
    try {
      window.localStorage.setItem('ns_onboarding_done', '1');
    } catch {
      // ignore
    }
    onClose();
  };

  const copyCmd = async (label: string, cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(label);
      window.setTimeout(() => setCopied(null), 1800);
    } catch {
      // ignore
    }
  };

  const liveReady = Boolean(health?.tshark?.live_capture_ready && ifaceInfo?.live_capture_ready);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
      <div className="w-full max-w-2xl rounded-2xl border border-slate-700 bg-[#0b101d] p-6 shadow-2xl">
        <div className="flex items-start justify-between">
          <div className="flex items-center gap-2.5">
            <div className="rounded-xl border border-cyan-500/40 bg-cyan-500/15 p-2 text-cyan-300">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-100">Welcome to NetSentinel — Setup Check</h2>
              <p className="text-xs text-slate-400">
                Auto-detecting your best network card, capture permissions, and AI detection engine
              </p>
            </div>
          </div>
          <button onClick={finish} className="rounded border border-slate-800 p-1 text-slate-400 hover:text-white" aria-label="Close setup wizard">
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Status Cards */}
        <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-3 text-xs">
          <div className={`rounded-lg border p-3 ${health?.database?.connected ? 'border-emerald-500/35 bg-emerald-500/10' : 'border-slate-800 bg-slate-950'}`}>
            <div className="flex items-center justify-between"><span className="text-slate-400">Storage</span><CheckCircle2 className={`h-4 w-4 ${health?.database?.connected ? 'text-emerald-400' : 'text-slate-600'}`} /></div>
            <div className="mt-1 font-mono font-semibold text-slate-100">{health?.database?.connected ? 'SQLite + DuckDB' : 'Checking…'}</div>
          </div>
          <div className={`rounded-lg border p-3 ${liveReady ? 'border-emerald-500/35 bg-emerald-500/10' : 'border-amber-500/35 bg-amber-500/10'}`}>
            <div className="flex items-center justify-between"><span className="text-slate-400">Capture Rights</span><Terminal className={`h-4 w-4 ${liveReady ? 'text-emerald-400' : 'text-amber-400'}`} /></div>
            <div className="mt-1 font-mono font-semibold text-slate-100">{liveReady ? 'Ready (no sudo)' : 'Demo Fallback'}</div>
          </div>
          <div className={`rounded-lg border p-3 ${health?.ml_model?.loaded ? 'border-emerald-500/35 bg-emerald-500/10' : 'border-slate-800 bg-slate-950'}`}>
            <div className="flex items-center justify-between"><span className="text-slate-400">AI Engine</span><CheckCircle2 className={`h-4 w-4 ${health?.ml_model?.loaded ? 'text-emerald-400' : 'text-slate-600'}`} /></div>
            <div className="mt-1 font-mono font-semibold text-slate-100">{health?.ml_model?.loaded ? 'Ready (ONNX)' : 'Loading…'}</div>
          </div>
        </div>

        {/* Auto-selected NIC */}
        {ifaceInfo && ifaceInfo.interfaces.length > 0 && (
          <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/60 p-3.5 text-xs">
            <div className="mb-1.5 flex items-center justify-between">
              <span className="font-semibold text-slate-200">Recommended Network Interface</span>
              <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">Auto-selected</span>
            </div>
            <select
              value={chosenIface}
              onChange={(e) => setChosenIface(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              {ifaceInfo.interfaces.map((i) => (
                <option key={i.id} value={i.name}>
                  {i.name} — {i.description}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Missing Permission Fixes */}
        {!liveReady && (
          <div className="mt-4 space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs">
            <div className="font-semibold text-amber-200">
              Live capture needs permissions — you can click Demo Mode below right now, or enable live capture:
            </div>
            {[
              { label: 'Linux', cmd: 'sudo usermod -aG wireshark $USER && newgrp wireshark' },
              { label: 'macOS', cmd: 'brew install --cask wireshark-chmodbpf' },
              { label: 'Windows', cmd: 'Install Wireshark and check "Install Npcap"' },
            ].map((item) => (
              <div key={item.label} className="flex items-center justify-between gap-2 rounded bg-slate-950/70 px-2.5 py-1.5 font-mono text-[11px]">
                <span className="truncate text-slate-200"><strong className="text-cyan-300">{item.label}:</strong> {item.cmd}</span>
                <button onClick={() => copyCmd(item.label, item.cmd)} className="shrink-0 text-slate-400 hover:text-white">
                  {copied === item.label ? 'Copied' : <Copy className="h-3.5 w-3.5" />}
                </button>
              </div>
            ))}
          </div>
        )}

        <div className="mt-5 flex flex-wrap items-center justify-between gap-2">
          <button onClick={finish} className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-700">
            Skip to Guided Lab
          </button>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => { onStartDemo(); finish(); }}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                liveReady
                  ? 'border border-cyan-500/40 bg-cyan-500/15 text-cyan-200 hover:bg-cyan-500/25'
                  : 'bg-cyan-500 text-slate-950 hover:bg-cyan-400'
              }`}
            >
              <Play className="h-3.5 w-3.5" /> Start Demo Mode
            </button>
            {liveReady && chosenIface && (
              <button
                onClick={() => { onStartLive(chosenIface); finish(); }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                <Radio className="h-3.5 w-3.5" /> Start Live on {chosenIface}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
