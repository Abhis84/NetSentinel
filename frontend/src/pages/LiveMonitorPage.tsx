import React, { useEffect, useRef, useState } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { AlertCircle, Pause, Play, Radio, RefreshCw, Square } from 'lucide-react';
import { api } from '../api/client';
import type { CaptureSession, PacketRecord } from '../types/api';
import { formatTime, Panel, ProtoBadge, SlideOverDrawer } from '../components/ui';

interface Props {
  sessions: CaptureSession[];
  selectedSessionId: number | null;
  livePackets: PacketRecord[];
  paused: boolean;
  onTogglePause: () => void;
  onSessionChange: (id: number | null) => void;
  onRefresh: () => void;
}

export const LiveMonitorPage: React.FC<Props> = ({
  sessions,
  selectedSessionId,
  livePackets,
  paused,
  onTogglePause,
  onSessionChange,
  onRefresh,
}) => {
  const [packets, setPackets] = useState<PacketRecord[]>([]);
  const [protocol, setProtocol] = useState('ALL');
  const [ipFilter, setIpFilter] = useState('');
  const [portFilter, setPortFilter] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [selectedPacket, setSelectedPacket] = useState<PacketRecord | null>(null);
  const [captureInfo, setCaptureInfo] = useState<import('../types/api').InterfaceInfo | null>(null);
  const [selectedIface, setSelectedIface] = useState('');
  const [bpfFilter, setBpfFilter] = useState('');
  const [captureMsg, setCaptureMsg] = useState<string | null>(null);
  const tableContainerRef = useRef<HTMLDivElement>(null);

  const loadPackets = async () => {
    try {
      const res = await api.packets({
        session_id: selectedSessionId,
        protocol,
        ip: ipFilter,
        port: portFilter,
        flagged_only: flaggedOnly,
        limit: 200,
      });
      setPackets(res.items);
    } catch {
      // handled silently in polling
    }
  };

  useEffect(() => {
    loadPackets();
    api.interfaces().then((info) => {
      setCaptureInfo(info);
      if (!selectedIface) {
        setSelectedIface(info.default_interface || info.interfaces[0]?.name || '');
      }
    }).catch(() => {});
  }, [selectedSessionId, protocol, flaggedOnly]);

  // Merge incoming WS packets into view when not paused
  const displayed = React.useMemo(() => {
    const mergedMap = new Map<number, PacketRecord>();
    for (const p of packets) mergedMap.set(p.id, p);
    if (!paused) {
      for (const lp of livePackets) {
        if (selectedSessionId && lp.session_id !== selectedSessionId) continue;
        if (protocol !== 'ALL' && lp.protocol !== protocol) continue;
        if (flaggedOnly && !lp.is_flagged) continue;
        if (ipFilter.trim() && !lp.src_ip.includes(ipFilter.trim()) && !lp.dst_ip.includes(ipFilter.trim())) continue;
        if (portFilter.trim() && /^\d+$/.test(portFilter.trim())) {
          const portNum = Number(portFilter.trim());
          if (lp.src_port !== portNum && lp.dst_port !== portNum) continue;
        }
        mergedMap.set(lp.id, lp);
      }
    }
    return Array.from(mergedMap.values()).sort((a, b) => b.id - a.id).slice(0, 2000);
  }, [packets, livePackets, paused, selectedSessionId, protocol, flaggedOnly, ipFilter, portFilter]);

  const rowVirtualizer = useVirtualizer({
    count: displayed.length,
    getScrollElement: () => tableContainerRef.current,
    estimateSize: () => 28,
    overscan: 12,
  });

  const handleStartLive = async () => {
    if (!selectedIface) return;
    setCaptureMsg(null);
    try {
      const res = await api.startCapture({
        interface: selectedIface,
        bpf_filter: bpfFilter.trim() || undefined,
      });
      onSessionChange(res.session_id);
      const info = await api.interfaces();
      setCaptureInfo(info);
      onRefresh();
    } catch (e) {
      setCaptureMsg(e instanceof Error ? e.message : 'Unable to start capture');
    }
  };

  const handleStopLive = async () => {
    await api.stopCapture();
    const info = await api.interfaces();
    setCaptureInfo(info);
    onRefresh();
  };

  return (
    <div className="space-y-4">
      {/* Live Capture Status & Graceful Fallback Banner */}
      <Panel
        title="Real-Time Live Interface Capture"
        subtitle={
          captureInfo?.capture_state?.running
            ? `Capturing live on ${captureInfo.capture_state.interface} via ${captureInfo.capture_state.capture_engine || 'tshark'} · ${(captureInfo.capture_state.live_pps ?? 0).toFixed(1)} pps · ${(captureInfo.capture_state.live_packets ?? 0).toLocaleString()} packets`
            : captureInfo?.message || 'Checking TShark/dumpcap availability…'
        }
        action={
          <div className="flex flex-wrap items-center gap-2">
            {captureInfo?.interfaces && captureInfo.interfaces.length > 0 && (
              <>
                <select
                  value={selectedIface}
                  onChange={(e) => setSelectedIface(e.target.value)}
                  disabled={captureInfo?.capture_state?.running}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
                >
                  {captureInfo.interfaces.map((i) => (
                    <option key={i.id} value={i.name}>
                      {i.name} — {i.description}
                    </option>
                  ))}
                </select>
                <input
                  value={bpfFilter}
                  onChange={(e) => setBpfFilter(e.target.value)}
                  disabled={captureInfo?.capture_state?.running}
                  placeholder="Optional BPF filter (e.g. tcp or port 53)"
                  className="w-56 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
                />
              </>
            )}
            {captureInfo?.capture_state?.running ? (
              <button
                onClick={handleStopLive}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500/20 px-3 py-1.5 text-xs font-semibold text-rose-200 border border-rose-500/40 hover:bg-rose-500/30"
              >
                <Square className="h-3.5 w-3.5" /> Stop Capture
              </button>
            ) : (
              <button
                onClick={handleStartLive}
                disabled={!captureInfo?.live_capture_ready}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Radio className="h-3.5 w-3.5" /> Start Live Capture
              </button>
            )}
          </div>
        }
      >
        {(!captureInfo?.live_capture_ready || captureMsg) && (
          <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              {captureMsg ||
                'Live packet capture is unavailable in the current permission context. All features work seamlessly via PCAP Lab & Replay Mode.'}
            </span>
          </div>
        )}
      </Panel>

      {/* Packet Feed Filter Bar */}
      <Panel
        title="Real-Time Packet Feed"
        subtitle={`Showing ${displayed.length} packets ${paused ? '(Paused)' : '(Streaming)'}`}
        action={
          <div className="flex items-center gap-2">
            <button
              onClick={onTogglePause}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                paused
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                  : 'border-amber-500/40 bg-amber-500/15 text-amber-200'
              }`}
            >
              {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
              {paused ? 'Resume' : 'Pause'}
            </button>
            <button
              onClick={loadPackets}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/70 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </div>
        }
      >
        <div className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
          <select
            value={selectedSessionId ?? ''}
            onChange={(e) => onSessionChange(e.target.value ? Number(e.target.value) : null)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All Sessions</option>
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} {s.name}
              </option>
            ))}
          </select>

          <select
            value={protocol}
            onChange={(e) => setProtocol(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            {['ALL', 'TCP', 'UDP', 'ICMP', 'DNS', 'HTTP', 'TLS', 'ARP', 'Other'].map((p) => (
              <option key={p} value={p}>
                Protocol: {p}
              </option>
            ))}
          </select>

          <input
            value={ipFilter}
            onChange={(e) => setIpFilter(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadPackets()}
            placeholder="Filter IP (src/dst)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />

          <input
            value={portFilter}
            onChange={(e) => setPortFilter(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadPackets()}
            placeholder="Filter Port (e.g. 443)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />

          <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={flaggedOnly}
              onChange={(e) => setFlaggedOnly(e.target.checked)}
              className="rounded border-slate-600 bg-slate-800 accent-rose-500"
            />
            Flagged packets only
          </label>
        </div>

        <div ref={tableContainerRef} data-lenis-prevent className="max-h-[540px] overflow-auto rounded-lg border border-slate-800">
          <div className="sticky top-0 z-10 grid grid-cols-[76px_64px_175px_175px_56px_54px_1fr] border-b border-slate-800 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-400">
            <span>Time</span><span>Proto</span><span>Source</span><span>Destination</span><span>Flags</span><span>Len</span><span>Info</span>
          </div>
          {displayed.length === 0 ? (
            <div className="py-10 text-center font-sans text-xs text-slate-500">
              No packets match the current filters. Start a live capture from the top bar.
            </div>
          ) : (
            <div style={{ height: `${rowVirtualizer.getTotalSize()}px`, position: 'relative' }}>
              {rowVirtualizer.getVirtualItems().map((vRow) => {
                const p = displayed[vRow.index];
                const rowColor = p.is_flagged || (p.tcp_flags && p.tcp_flags.includes('R'))
                  ? 'bg-rose-500/14 border-l-2 border-l-rose-500'
                  : p.tcp_flags && p.tcp_flags.includes('S') && !p.tcp_flags.includes('A')
                    ? 'bg-amber-500/10 border-l-2 border-l-amber-400'
                    : p.protocol === 'HTTP'
                      ? 'bg-emerald-500/8 border-l-2 border-l-emerald-400'
                      : p.protocol === 'TLS'
                        ? 'bg-violet-500/8 border-l-2 border-l-violet-400'
                        : p.protocol === 'DNS'
                          ? 'bg-sky-500/8 border-l-2 border-l-sky-400'
                          : 'border-l-2 border-l-transparent';
                return (
                  <div
                    key={p.id}
                    onClick={() => setSelectedPacket(p)}
                    style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      width: '100%',
                      height: `${vRow.size}px`,
                      transform: `translateY(${vRow.start}px)`,
                    }}
                    className={`grid cursor-pointer grid-cols-[76px_64px_175px_175px_56px_54px_1fr] items-center border-b border-slate-800/50 px-3 font-mono text-[11px] transition hover:brightness-125 ${rowColor}`}
                  >
                    <span className="truncate text-slate-400">{formatTime(p.timestamp)}</span>
                    <span><ProtoBadge protocol={p.protocol} /></span>
                    <span className="truncate pr-2 text-slate-200">{p.src_ip}{p.src_port ? <span className="text-slate-500">:{p.src_port}</span> : ''}</span>
                    <span className="truncate pr-2 text-slate-200">{p.dst_ip}{p.dst_port ? <span className="text-slate-500">:{p.dst_port}</span> : ''}</span>
                    <span className="text-cyan-300">{p.tcp_flags || '—'}</span>
                    <span className="text-slate-400">{p.length}</span>
                    <span className="truncate font-sans text-slate-300">
                      {p.is_flagged && <span className="mr-1.5 rounded bg-rose-500/20 px-1 py-0.5 text-[10px] font-semibold text-rose-300">FLAG</span>}
                      {p.info}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </Panel>

      <SlideOverDrawer
        open={Boolean(selectedPacket)}
        onClose={() => setSelectedPacket(null)}
        title={`Packet #${selectedPacket?.id ?? ''}`}
        subtitle={selectedPacket ? `${selectedPacket.protocol} · ${formatTime(selectedPacket.timestamp)}` : ''}
      >
        {selectedPacket && (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 font-mono">
              <div><div className="text-[10px] text-slate-500">SOURCE</div><div className="text-slate-100">{selectedPacket.src_ip}:{selectedPacket.src_port ?? '-'}</div></div>
              <div><div className="text-[10px] text-slate-500">DESTINATION</div><div className="text-slate-100">{selectedPacket.dst_ip}:{selectedPacket.dst_port ?? '-'}</div></div>
              <div><div className="text-[10px] text-slate-500">PROTOCOL</div><div className="mt-0.5"><ProtoBadge protocol={selectedPacket.protocol} /></div></div>
              <div><div className="text-[10px] text-slate-500">LENGTH / FLAGS</div><div className="text-slate-200">{selectedPacket.length} B · {selectedPacket.tcp_flags || 'None'}</div></div>
            </div>
            <div>
              <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Summary</h4>
              <p className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 font-mono text-slate-200">{selectedPacket.info}</p>
            </div>
            {selectedPacket.dns_query && (
              <div>
                <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">DNS Metadata</h4>
                <div className="space-y-1 rounded-lg border border-emerald-500/25 bg-emerald-500/10 p-3 font-mono text-emerald-100">
                  <div>Query: {selectedPacket.dns_query}</div>
                  <div>Type: {selectedPacket.dns_qtype || 'A'} · RCODE: {selectedPacket.dns_rcode ?? 0}</div>
                </div>
              </div>
            )}
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
};
