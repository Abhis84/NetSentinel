import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import gsap from 'gsap';
import {
  Activity,
  Bell,
  Cpu,
  FileBarChart2,
  FileUp,
  Layers,
  LayoutDashboard,
  Menu,
  Radio,
  Shield,
  Square,
  Terminal,
  Users,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import { api } from './api/client';
import { useLiveSocket } from './hooks/useLiveSocket';
import { useLocomotiveScroll } from './hooks/useLocomotiveScroll';
import type {
  CaptureSession,
  DashboardSummary,
  InterfaceInfo,
  PacketRecord,
  ProtocolDistribution,
  WSEvent,
} from './types/api';
import { OverviewPage } from './pages/OverviewPage';
import { LiveMonitorPage } from './pages/LiveMonitorPage';
import { AlertsPage } from './pages/AlertsPage';
import { SuspiciousIpsPage } from './pages/SuspiciousIpsPage';
import { PcapLabPage } from './pages/PcapLabPage';
import { MlInsightsPage } from './pages/MlInsightsPage';
import { ReportsPage } from './pages/ReportsPage';
import { WiresharkPage } from './pages/WiresharkPage';
import { WorkbenchPage } from './pages/WorkbenchPage';
import { LiteModePage } from './pages/LiteModePage';
import { OnboardingWizard } from './components/OnboardingWizard';
import { DecryptionHelperModal } from './components/DecryptionHelperModal';

type UIMode = 'home' | 'guided' | 'pro';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'live', label: 'Live Monitor', icon: Activity },
  { id: 'wireshark', label: 'Deep Inspector', icon: Layers },
  { id: 'workbench', label: 'Toolkit & Graphs', icon: Terminal },
  { id: 'alerts', label: 'Alerts & Triage', icon: Bell },
  { id: 'ips', label: 'Suspicious IPs', icon: Users },
  { id: 'pcap', label: 'PCAP Lab & Replay', icon: FileUp },
  { id: 'ml', label: 'ML Insights', icon: Cpu },
  { id: 'reports', label: 'Reports', icon: FileBarChart2 },
] as const;

type PageId = (typeof NAV_ITEMS)[number]['id'];

export default function App() {
  const [page, setPage] = useState<PageId>('overview');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sessions, setSessions] = useState<CaptureSession[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<number | null>(null);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [protocols, setProtocols] = useState<ProtocolDistribution | null>(null);
  const [livePackets, setLivePackets] = useState<PacketRecord[]>([]);
  const [ifaceInfo, setIfaceInfo] = useState<InterfaceInfo | null>(null);
  const [selectedIface, setSelectedIface] = useState<string>('');
  const [paused, setPaused] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [themeMode, setThemeMode] = useState<string>('dark');
  const [colorblind, setColorblind] = useState(false);
  const [contrast, setContrast] = useState(1.0);
  const [iconScale, setIconScale] = useState(1.0);
  const [uiMode, setUiMode] = useState<UIMode>(() => {
    try {
      const saved = window.localStorage.getItem('ns_ui_mode') as UIMode | null;
      return saved === 'home' || saved === 'guided' || saved === 'pro' ? saved : 'guided';
    } catch {
      return 'guided';
    }
  });
  const [wizardOpen, setWizardOpen] = useState<boolean>(() => {
    try {
      return !window.localStorage.getItem('ns_onboarding_done');
    } catch {
      return false;
    }
  });
  const [decryptOpen, setDecryptOpen] = useState(false);
  const [maskSensitive, setMaskSensitive] = useState(true); // Default ON for safe lab viewing
  const [hasTlsKey, setHasTlsKey] = useState(false);
  const [pendingFilter, setPendingFilter] = useState<string>('');
  const mainRef = useRef<HTMLElement>(null);

  const changeUiMode = (mode: UIMode) => {
    setUiMode(mode);
    try {
      window.localStorage.setItem('ns_ui_mode', mode);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    fetch('/api/suite/decryption-keys')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        const list = d?.items || [];
        setHasTlsKey(list.some((k: { enabled?: boolean; protocol?: string }) => k.enabled && k.protocol?.toLowerCase() === 'tls'));
      })
      .catch(() => {});
  }, [decryptOpen]);
  const toastRef = useRef<HTMLDivElement>(null);

  // Smooth inertia scrolling across dashboard views (Locomotive Scroll v5)
  useLocomotiveScroll(page);

  // GSAP crisp view entrance transition on navigation
  useLayoutEffect(() => {
    const prefersReduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced || !mainRef.current) return;
    gsap.fromTo(
      mainRef.current,
      { opacity: 0.4, y: 12 },
      { opacity: 1, y: 0, duration: 0.36, ease: 'power2.out', clearProps: 'transform' }
    );
  }, [page]);

  // GSAP alert toast slide-in
  useEffect(() => {
    if (!toast || !toastRef.current) return;
    gsap.fromTo(
      toastRef.current,
      { x: 36, opacity: 0, scale: 0.96 },
      { x: 0, opacity: 1, scale: 1, duration: 0.35, ease: 'back.out(1.4)' }
    );
  }, [toast]);

  const refreshData = useCallback(async (sidOverride?: number | null) => {
    const sid = sidOverride !== undefined ? sidOverride : selectedSessionId;
    try {
      const [sessRes, sumRes, protoRes, ifRes] = await Promise.all([
        api.sessions(),
        api.summary(sid),
        api.protocols(sid),
        api.interfaces(),
      ]);
      setSessions(sessRes);
      setSummary(sumRes);
      setProtocols(protoRes);
      setIfaceInfo(ifRes);
      setSelectedIface((cur) => cur || ifRes.default_interface || ifRes.interfaces[0]?.name || '');
    } catch {
      // Backend might be warming up
    }
  }, [selectedSessionId]);

  useEffect(() => {
    refreshData();
    const interval = window.setInterval(() => refreshData(), 6000);
    return () => window.clearInterval(interval);
  }, [refreshData]);

  const showToast = (msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 4500);
  };

  const handleWSEvent = useCallback(
    (evt: WSEvent) => {
      if (evt.type === 'packet_batch') {
        const pkts = (evt.data.packets as PacketRecord[]) || [];
        if (pkts.length > 0 && !paused) {
          setLivePackets((prev) => [...pkts.slice(-50), ...prev].slice(0, 250));
        }
      } else if (evt.type === 'alert') {
        const title = String(evt.data.title || 'New alert');
        const sev = String(evt.data.severity || 'Medium');
        showToast(`[${sev}] ${title}`);
        refreshData();
      } else if (evt.type === 'metrics_tick' || evt.type === 'session_status') {
        refreshData();
      }
    },
    [paused, refreshData]
  );

  const { connected } = useLiveSocket(handleWSEvent);

  const handleStartLive = async (ifaceOverride?: string) => {
    const targetIface = ifaceOverride || selectedIface || ifaceInfo?.default_interface || '';
    if (!targetIface) {
      showToast('No capturable interface available. Check permissions on Live Monitor or use PCAP Lab.');
      setPage('live');
      return;
    }
    try {
      const res = await api.startCapture({ interface: targetIface });
      setSelectedSessionId(res.session_id);
      setLivePackets([]);
      showToast(`Live capture started on ${targetIface} via ${res.capture_engine || 'tshark'} (Session #${res.session_id})`);
      refreshData(res.session_id);
    } catch (e) {
      showToast(e instanceof Error ? e.message : 'Unable to start live capture');
    }
  };

  const handleStopLive = async () => {
    try {
      await api.stopCapture();
      showToast('Live capture stopped.');
      refreshData();
    } catch (e) {
      showToast(e instanceof Error ? e.message : 'Unable to stop live capture');
    }
  };

  const activeTitle = NAV_ITEMS.find((n) => n.id === page)?.label || 'Overview';
  const replay = summary?.replay_state;
  const liveState = summary?.live_state;

  return (
    <div
      className={`flex min-h-screen bg-[#090d16] text-slate-100 ${
        themeMode === 'high-contrast' ? 'brightness-110' : themeMode === 'light' ? 'invert hue-rotate-180' : ''
      } ${colorblind ? 'saturate-75' : ''}`}
      style={{ filter: `contrast(${contrast})`, fontSize: `${iconScale * 100}%` }}
    >
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/75 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-800/90 bg-[#0b101d] transition-transform lg:static lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex items-center justify-between border-b border-slate-800/90 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-500/40 bg-cyan-500/15 text-cyan-300 shadow-[0_0_20px_rgba(34,211,238,0.18)]">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wide text-slate-100">NetSentinel</div>
              <div className="font-mono text-[10px] uppercase tracking-widest text-cyan-400">Defensive NIDS</div>
            </div>
          </div>
          <button
            onClick={() => setSidebarOpen(false)}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = page === item.id;
            return (
              <button
                key={item.id}
                onClick={() => {
                  setPage(item.id);
                  setSidebarOpen(false);
                }}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-xs font-medium transition ${
                  active
                    ? 'border border-cyan-500/30 bg-cyan-500/15 text-cyan-200'
                    : 'border border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
                {item.id === 'alerts' && (summary?.kpis?.open_alerts ?? 0) > 0 && (
                  <span className="ml-auto rounded-full bg-rose-500/20 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                    {summary?.kpis.open_alerts}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/90 p-4 text-[11px] text-slate-400">
          <div className="flex items-center justify-between">
            <span>Telemetry Stream</span>
            <span
              className={`inline-flex items-center gap-1 font-mono ${
                connected ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              {connected ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
              {connected ? 'LIVE' : 'RETRY'}
            </span>
          </div>
          <div className="mt-2 flex items-center justify-between">
            <span>ML Engine</span>
            <span className="font-mono text-slate-300">
              {summary?.ml_badge?.is_synthetic ? 'Synthetic' : 'External'}
            </span>
          </div>
          {replay?.running && (
            <div className="mt-3">
              <div className="mb-1 flex justify-between font-mono text-[10px] text-cyan-300">
                <span className="truncate pr-1">Replaying…</span>
                <span>{replay.progress.toFixed(0)}%</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div className="h-full bg-cyan-400 transition-all" style={{ width: `${replay.progress}%` }} />
              </div>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 bg-[#090d16]/85 px-4 py-3 backdrop-blur-md lg:px-6">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setSidebarOpen(true)}
              className="rounded-lg border border-slate-800 p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div>
              <h1 className="text-base font-semibold text-slate-100">{activeTitle}</h1>
              <p className="text-[11px] text-slate-500">
                Passive Monitoring · Hybrid Rule + Random Forest + Isolation Forest
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* 3-Tier UI Mode Switcher */}
            <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-[11px] font-medium">
              {([
                { id: 'home', label: 'Home / Student' },
                { id: 'guided', label: 'Guided Lab' },
                { id: 'pro', label: 'SOC Pro' },
              ] as const).map((m) => (
                <button
                  key={m.id}
                  onClick={() => changeUiMode(m.id)}
                  className={`rounded-md px-2 py-1 transition ${
                    uiMode === m.id
                      ? 'bg-cyan-500/20 text-cyan-200'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>

            <button
              onClick={() => setDecryptOpen(true)}
              className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition ${
                hasTlsKey
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                  : 'border-amber-500/35 bg-amber-500/10 text-amber-200 hover:border-amber-400'
              }`}
              title="Open Lab Decryption Helper & Mask Auth/Cookies setting"
            >
              {hasTlsKey ? 'Decrypted' : 'Encrypted (Metadata Only)'}
            </button>

            <button
              onClick={() => setWizardOpen(true)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-300 hover:border-slate-500"
            >
              Setup Check
            </button>

            {liveState?.running && (
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1.5 font-mono text-[11px] font-semibold text-emerald-300">
                <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-400" />
                {liveState.interface} · {(liveState.live_pps ?? 0).toFixed(1)} pps
              </span>
            )}

            <select
              value={selectedSessionId ?? ''}
              onChange={(e) => setSelectedSessionId(e.target.value ? Number(e.target.value) : null)}
              className="max-w-[200px] rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">All Capture Sessions</option>
              {sessions.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} {s.name}
                </option>
              ))}
            </select>

            {ifaceInfo?.interfaces && ifaceInfo.interfaces.length > 0 && !liveState?.running && (
              <select
                value={selectedIface}
                onChange={(e) => setSelectedIface(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                title="Select network interface for live passive capture"
              >
                {ifaceInfo.interfaces.map((i) => (
                  <option key={i.id} value={i.name}>
                    {i.name}
                  </option>
                ))}
              </select>
            )}

            {liveState?.running ? (
              <button
                onClick={handleStopLive}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/20 px-3 py-1.5 text-xs font-semibold text-rose-100 transition hover:bg-rose-500/30"
              >
                <Square className="h-3.5 w-3.5" /> Stop Live
              </button>
            ) : (
              <button
                onClick={() => handleStartLive()}
                disabled={!ifaceInfo?.live_capture_ready}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-45"
                title={ifaceInfo?.live_capture_ready ? 'Start real-time passive packet capture' : ifaceInfo?.message}
              >
                <Radio className="h-3.5 w-3.5" /> Start Live
              </button>
            )}
          </div>
        </header>

        <main ref={mainRef} className="flex-1 p-4 lg:p-6">
          {(uiMode === 'home' || uiMode === 'guided') && page === 'overview' ? (
            <LiteModePage
              summary={summary}
              tier={uiMode}
              hasTlsKey={hasTlsKey}
              onSwitchPro={() => changeUiMode('pro')}
              onOpenDecryptHelper={() => setDecryptOpen(true)}
              onOpenFilter={(expr) => {
                setPendingFilter(expr);
                setPage('wireshark');
              }}
              onStartDemo={async () => {
                try {
                  const res = await api.startReplay({ file_name: 'mixed_attack_lab.pcap', source: 'sample', speed: 5 });
                  setSelectedSessionId(res.session_id);
                  showToast(`Demo capture started (Session #${res.session_id})`);
                  refreshData(res.session_id);
                } catch (e) {
                  showToast(e instanceof Error ? e.message : 'Demo replay failed');
                }
              }}
            />
          ) : (
            <>
          {page === 'overview' && (
            <OverviewPage
              summary={summary}
              protocols={protocols}
              onNavigate={(p) => setPage(p as PageId)}
              onStartLive={() => handleStartLive()}
              liveReady={Boolean(ifaceInfo?.live_capture_ready)}
              defaultInterface={selectedIface || ifaceInfo?.default_interface || null}
            />
          )}
          {page === 'live' && (
            <LiveMonitorPage
              sessions={sessions}
              selectedSessionId={selectedSessionId}
              livePackets={livePackets}
              paused={paused}
              onTogglePause={() => setPaused((p) => !p)}
              onSessionChange={setSelectedSessionId}
              onRefresh={() => refreshData()}
            />
          )}
          {page === 'wireshark' && (
            <WiresharkPage
              selectedSessionId={selectedSessionId}
              onSessionChange={setSelectedSessionId}
              maskSensitive={maskSensitive}
              onToggleMask={() => setMaskSensitive((m) => !m)}
              initialFilter={pendingFilter}
              onClearInitialFilter={() => setPendingFilter('')}
            />
          )}
          {page === 'workbench' && (
            <WorkbenchPage
              sessions={sessions}
              selectedSessionId={selectedSessionId}
              onSessionChange={setSelectedSessionId}
              onRefresh={() => refreshData()}
              themeMode={themeMode}
              colorblind={colorblind}
              contrast={contrast}
              iconScale={iconScale}
              onThemeChange={(opts) => {
                if (opts.mode !== undefined) setThemeMode(opts.mode);
                if (opts.colorblind !== undefined) setColorblind(opts.colorblind);
                if (opts.contrast !== undefined) setContrast(opts.contrast);
                if (opts.iconScale !== undefined) setIconScale(opts.iconScale);
              }}
            />
          )}
          {page === 'alerts' && (
            <AlertsPage
              sessions={sessions}
              selectedSessionId={selectedSessionId}
              onRefreshGlobal={() => refreshData()}
            />
          )}
          {page === 'ips' && <SuspiciousIpsPage />}
          {page === 'pcap' && (
            <PcapLabPage
              sessions={sessions}
              selectedSessionId={selectedSessionId}
              replayState={replay || null}
              onReplayStarted={(sid) => {
                setSelectedSessionId(sid);
                setLivePackets([]);
                showToast(`Replay started (Session #${sid})`);
              }}
              onOpenInspectorFilter={(expr) => {
                setPendingFilter(expr);
                setPage('wireshark');
              }}
              onRefresh={() => refreshData()}
            />
          )}
          {page === 'ml' && <MlInsightsPage />}
          {page === 'reports' && <ReportsPage sessions={sessions} />}
            </>
          )}
        </main>
      </div>

      <OnboardingWizard
        open={wizardOpen}
        onClose={() => setWizardOpen(false)}
        onStartLive={(iface) => handleStartLive(iface)}
        onStartDemo={async () => {
          try {
            const res = await api.startReplay({ file_name: 'mixed_attack_lab.pcap', source: 'sample', speed: 5 });
            setSelectedSessionId(res.session_id);
            showToast(`Demo replay started (Session #${res.session_id})`);
            refreshData(res.session_id);
          } catch (e) {
            showToast(e instanceof Error ? e.message : 'Demo replay failed');
          }
        }}
      />

      <DecryptionHelperModal
        open={decryptOpen}
        onClose={() => setDecryptOpen(false)}
        sessionId={selectedSessionId}
        maskSensitive={maskSensitive}
        onToggleMask={() => setMaskSensitive((m) => !m)}
      />

      {/* Live Toast */}
      {toast && (
        <div
          ref={toastRef}
          className="fixed bottom-4 right-4 z-50 max-w-sm rounded-xl border border-cyan-500/40 bg-slate-900/95 px-4 py-3 text-xs text-cyan-100 shadow-2xl backdrop-blur"
        >
          <div className="flex items-start justify-between gap-3">
            <span>{toast}</span>
            <button onClick={() => setToast(null)} className="text-slate-400 hover:text-white">
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
