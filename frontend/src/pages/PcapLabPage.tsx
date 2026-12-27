import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  Code2,
  Copy,
  ExternalLink,
  FileSearch,
  FileUp,
  Lock,
  Play,
  ShieldAlert,
  Square,
  Unlock,
  Upload,
} from 'lucide-react';
import { api } from '../api/client';
import type { CaptureSession, PcapAnalysisReport, PcapFileInfo, ReplayState } from '../types/api';
import { formatBytes, formatDateTime, Panel, SeverityBadge, SlideOverDrawer } from '../components/ui';

interface Props {
  sessions: CaptureSession[];
  selectedSessionId: number | null;
  replayState: ReplayState | null;
  onReplayStarted: (sessionId: number) => void;
  onOpenInspectorFilter: (expr: string) => void;
  onRefresh: () => void;
}

export const PcapLabPage: React.FC<Props> = ({
  sessions,
  selectedSessionId,
  replayState,
  onReplayStarted,
  onOpenInspectorFilter,
  onRefresh,
}) => {
  const [tab, setTab] = useState<'lab' | 'analysis'>('lab');
  const [files, setFiles] = useState<PcapFileInfo[]>([]);
  const [speed, setSpeed] = useState<number>(5);
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Detailed File Analysis state
  const [analysisSessionId, setAnalysisSessionId] = useState<number | null>(selectedSessionId ?? sessions[0]?.id ?? null);
  const [report, setReport] = useState<PcapAnalysisReport | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadFiles = async () => {
    try {
      const res = await api.pcapFiles();
      setFiles(res.files);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadFiles();
  }, []);

  useEffect(() => {
    if (!analysisSessionId && (selectedSessionId || sessions[0]?.id)) {
      setAnalysisSessionId(selectedSessionId ?? sessions[0].id);
    }
  }, [selectedSessionId, sessions, analysisSessionId]);

  useEffect(() => {
    if (tab !== 'analysis' || !analysisSessionId) return;
    setAnalysisError(null);
    api
      .getPcapAnalysis(analysisSessionId)
      .then((r) => setReport(r))
      .catch(() => setReport(null));
  }, [tab, analysisSessionId]);

  const handleRunAnalysis = async () => {
    if (!analysisSessionId) return;
    setAnalyzing(true);
    setAnalysisError(null);
    try {
      const r = await api.analyzePcap(analysisSessionId);
      setReport(r);
    } catch (e) {
      setAnalysisError(e instanceof Error ? e.message : 'Detailed analysis failed');
    } finally {
      setAnalyzing(false);
    }
  };

  const copyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((c) => (c === key ? null : c)), 1800);
  };

  const handleUpload = async (file: File) => {
    setError(null);
    setUploadResult(null);
    setUploading(true);
    try {
      const res = await api.uploadPcap(file);
      setUploadResult(
        `Analyzed "${res.original_file}" → ${res.packet_count} packets, ${res.flow_count} flows, ${res.alert_count} alerts (Session #${res.session_id}).`
      );
      setAnalysisSessionId(res.session_id);
      await loadFiles();
      onRefresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  };

  const handleStartReplay = async (file: PcapFileInfo) => {
    setError(null);
    try {
      const res = await api.startReplay({ file_name: file.name, source: file.source, speed });
      onReplayStarted(res.session_id);
      setAnalysisSessionId(res.session_id);
      onRefresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Replay failed to start');
    }
  };

  const handleStopReplay = async () => {
    await api.stopReplay();
    onRefresh();
  };

  return (
    <div className="space-y-4">
      {/* Sub-tab bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/90 bg-slate-900/60 px-3 py-2">
        <div className="flex items-center gap-1">
          <button
            onClick={() => setTab('lab')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              tab === 'lab'
                ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40'
                : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
            }`}
          >
            <Upload className="h-3.5 w-3.5" /> Upload &amp; Replay
          </button>
          <button
            onClick={() => setTab('analysis')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              tab === 'analysis'
                ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40'
                : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
            }`}
          >
            <FileSearch className="h-3.5 w-3.5" /> File Analysis
          </button>
        </div>
        {tab === 'analysis' && report && (
          <button
            onClick={() => setAdvancedOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-cyan-500/40 hover:text-cyan-200"
          >
            <Code2 className="h-3.5 w-3.5" /> Advanced (capinfos / JSON)
          </button>
        )}
      </div>

      {tab === 'lab' ? (
        <>
          <Panel title="Upload PCAP / PCAPNG Capture" subtitle="Validated offline analysis (.pcap, .pcapng, .cap up to 50 MB)">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                const f = e.dataTransfer.files?.[0];
                if (f) handleUpload(f);
              }}
              onClick={() => fileInputRef.current?.click()}
              className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${
                dragActive
                  ? 'border-cyan-400 bg-cyan-500/10'
                  : 'border-slate-700 bg-slate-950/40 hover:border-slate-500'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".pcap,.pcapng,.cap"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) handleUpload(f);
                  e.target.value = '';
                }}
              />
              <div className="rounded-full border border-cyan-500/30 bg-cyan-500/10 p-3 text-cyan-300">
                {uploading ? <FileUp className="h-6 w-6 animate-bounce" /> : <Upload className="h-6 w-6" />}
              </div>
              <p className="mt-3 text-sm font-medium text-slate-200">
                {uploading ? 'Parsing packets and running detection engine…' : 'Drop a .pcap / .pcapng file here or click to browse'}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Extracts bidirectional flows, scores Random Forest + Isolation Forest, runs rule detectors, and logs alerts
              </p>
            </div>

            {uploadResult && (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
                <span>{uploadResult}</span>
                <button
                  onClick={() => setTab('analysis')}
                  className="inline-flex items-center gap-1 rounded border border-emerald-400/40 bg-emerald-500/20 px-2 py-0.5 text-[11px] font-semibold text-emerald-100 hover:bg-emerald-500/30"
                >
                  <FileSearch className="h-3 w-3" /> Open File Analysis
                </button>
              </div>
            )}
            {error && (
              <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {error}
              </div>
            )}
          </Panel>

          <Panel
            title="Replay / Demo Mode"
            subtitle="Stream local sample or uploaded PCAPs over WebSocket without requiring root/administrator privileges"
            action={
              <div className="flex items-center gap-2">
                <span className="text-xs text-slate-400">Speed:</span>
                {[1, 5, 10].map((s) => (
                  <button
                    key={s}
                    onClick={() => setSpeed(s)}
                    className={`rounded-lg border px-2.5 py-1 font-mono text-xs font-medium transition ${
                      speed === s
                        ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200'
                        : 'border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {s}x
                  </button>
                ))}
                {replayState?.running && (
                  <button
                    onClick={handleStopReplay}
                    className="ml-2 inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/20 px-3 py-1 text-xs font-semibold text-rose-200 hover:bg-rose-500/30"
                  >
                    <Square className="h-3 w-3" /> Stop
                  </button>
                )}
              </div>
            }
          >
            {replayState && (replayState.running || replayState.progress > 0) && (
              <div className="mb-4 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <div className="mb-1.5 flex items-center justify-between text-xs">
                  <span className="font-mono text-slate-200">
                    {replayState.file_name || 'Replay'} — <span className="capitalize text-cyan-300">{replayState.status}</span>
                  </span>
                  <span className="font-mono text-slate-400">{replayState.progress.toFixed(1)}%</span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-300"
                    style={{ width: `${Math.min(100, replayState.progress)}%` }}
                  />
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
              {files.map((f) => (
                <div
                  key={`${f.source}-${f.name}`}
                  className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-950/60 p-4 transition hover:border-slate-700"
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          f.source === 'sample'
                            ? 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300'
                            : 'border-violet-500/30 bg-violet-500/15 text-violet-300'
                        }`}
                      >
                        {f.source}
                      </span>
                      <span className="font-mono text-[11px] text-slate-400">{formatBytes(f.size_bytes)}</span>
                    </div>
                    <div className="mt-2 truncate font-mono text-sm font-medium text-slate-100">{f.name}</div>
                    <div className="mt-1 text-[11px] text-slate-500">{formatDateTime(f.modified_at)}</div>
                  </div>
                  <button
                    onClick={() => handleStartReplay(f)}
                    className="mt-4 inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
                  >
                    <Play className="h-3.5 w-3.5" /> Replay at {speed}x
                  </button>
                </div>
              ))}
            </div>
          </Panel>
        </>
      ) : (
        <div className="space-y-4">
          <Panel
            title="Detailed PCAP / PCAPNG File Analysis"
            subtitle="Non-destructive 5-section forensic & traffic-health report (metadata-only by default)"
            action={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={analysisSessionId ?? ''}
                  onChange={(e) => setAnalysisSessionId(e.target.value ? Number(e.target.value) : null)}
                  className="max-w-xs rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                >
                  {sessions.length === 0 && <option value="">No sessions yet</option>}
                  {sessions.map((s) => (
                    <option key={s.id} value={s.id}>
                      #{s.id} — {s.name} ({s.packet_count} pkts)
                    </option>
                  ))}
                </select>
                <button
                  onClick={handleRunAnalysis}
                  disabled={!analysisSessionId || analyzing}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <FileSearch className="h-3.5 w-3.5" />
                  {analyzing ? 'Analyzing…' : report ? 'Re-run Analysis' : 'Run Detailed Analysis'}
                </button>
              </div>
            }
          >
            {analysisError && (
              <div className="mb-3 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {analysisError}
              </div>
            )}

            {!report ? (
              <div className="rounded-xl border border-dashed border-slate-700 bg-slate-950/40 px-6 py-12 text-center">
                <FileSearch className="mx-auto h-8 w-8 text-slate-500" />
                <p className="mt-3 text-sm font-medium text-slate-300">
                  {analysisSessionId
                    ? 'No saved report for this session yet.'
                    : 'Upload or replay a PCAP first to generate a forensic report.'}
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  Click &ldquo;Run Detailed Analysis&rdquo; to inspect integrity, protocols, TCP health, DNS/TLS metadata, and MITRE-tagged findings.
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                {/* Headline banner */}
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/25 bg-cyan-500/10 px-4 py-3">
                  <div>
                    <div className="text-sm font-semibold text-cyan-100">{report.summary_headline}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-cyan-300/80">
                      {report.integrity.file_name} • generated {formatDateTime(report.generated_at)}
                    </div>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${
                      report.applications.decryption_enabled
                        ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                        : 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                    }`}
                  >
                    {report.applications.decryption_enabled ? (
                      <Unlock className="h-3.5 w-3.5" />
                    ) : (
                      <Lock className="h-3.5 w-3.5" />
                    )}
                    {report.applications.decryption_badge}
                  </span>
                </div>

                {/* Section 1: Integrity Summary Cards */}
                <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400">Container &amp; Size</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-slate-100 uppercase">{report.integrity.format}</div>
                    <div className="text-xs text-slate-400">
                      {formatBytes(report.integrity.size_bytes)} • {report.integrity.link_layer}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400">Packets &amp; Duration</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
                      {report.integrity.packet_count.toLocaleString()}
                    </div>
                    <div className="text-xs text-slate-400">{report.integrity.duration_seconds.toFixed(2)}s capture span</div>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400">Packet Health</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-slate-100">
                      {report.integrity.dropped_packets} drop
                    </div>
                    <div className="text-xs text-slate-400">
                      {report.integrity.out_of_order_packets} out-of-order • {report.integrity.duplicate_packets} dup
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                    <div className="text-[11px] uppercase tracking-wider text-slate-400">SHA-256 Digest</div>
                    <div className="mt-1 flex items-center gap-1.5 font-mono text-xs text-cyan-300">
                      <span className="truncate">{report.integrity.sha256.slice(0, 18)}…</span>
                      <button
                        onClick={() => copyText('sha256', report.integrity.sha256)}
                        className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-white"
                        title="Copy full SHA-256"
                      >
                        {copiedKey === 'sha256' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                    {report.integrity.truncation_warning && (
                      <div className="mt-1 inline-flex items-center gap-1 text-[11px] text-amber-300">
                        <AlertTriangle className="h-3 w-3" /> Snaplen truncation detected
                      </div>
                    )}
                  </div>
                </div>

                {/* Section 2: Protocol Hierarchy & Endpoints */}
                <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                  <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Protocol Hierarchy</h4>
                    <div className="mt-3 space-y-2">
                      {report.protocols.hierarchy.slice(0, 12).map((row, idx) => (
                        <div key={`${row.protocol}-${idx}`} className="text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span
                              className="truncate font-mono text-slate-200"
                              style={{ paddingLeft: `${Math.min(row.depth, 5) * 12}px` }}
                            >
                              {row.protocol}
                            </span>
                            <span className="shrink-0 font-mono text-slate-400">
                              {row.frames} pkts ({row.pct.toFixed(1)}%)
                            </span>
                          </div>
                          <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                            <div
                              className="h-full rounded-full bg-cyan-500/80"
                              style={{ width: `${Math.min(100, Math.max(2, row.pct))}%` }}
                            />
                          </div>
                        </div>
                      ))}
                      {report.protocols.hierarchy.length === 0 && (
                        <div className="text-xs text-slate-500">No hierarchy rows reported.</div>
                      )}
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Top Endpoints (Vendor &amp; Scope)
                    </h4>
                    <div className="mt-3 overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                            <th className="pb-2">Address</th>
                            <th className="pb-2">Scope</th>
                            <th className="pb-2">Vendor</th>
                            <th className="pb-2 text-right">Packets</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {report.protocols.top_endpoints.slice(0, 8).map((ep, i) => (
                            <tr key={`${ep.address}-${i}`}>
                              <td className="py-1.5 font-mono text-slate-200">{ep.address || '—'}</td>
                              <td className="py-1.5">
                                <span
                                  className={`rounded border px-1.5 py-0.5 text-[10px] ${
                                    ep.ip_scope === 'private'
                                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                      : 'border-sky-500/30 bg-sky-500/10 text-sky-300'
                                  }`}
                                >
                                  {ep.ip_scope || 'ip'}
                                </span>
                              </td>
                              <td className="py-1.5 text-slate-400">{ep.vendor || '—'}</td>
                              <td className="py-1.5 text-right font-mono text-slate-300">{ep.packets ?? 0}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>

                {/* Top Conversations */}
                {report.protocols.top_conversations.length > 0 && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Top Conversations</h4>
                    <div className="mt-3 overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                            <th className="pb-2">Source</th>
                            <th className="pb-2">Destination</th>
                            <th className="pb-2 text-right">Frames</th>
                            <th className="pb-2 text-right">Bytes</th>
                            <th className="pb-2 text-right">Duration</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {report.protocols.top_conversations.slice(0, 8).map((c, idx) => (
                            <tr key={idx}>
                              <td className="py-1.5 font-mono text-slate-200">{c.src || '—'}</td>
                              <td className="py-1.5 font-mono text-slate-200">{c.dst || '—'}</td>
                              <td className="py-1.5 text-right font-mono text-slate-300">{c.total_frames ?? 0}</td>
                              <td className="py-1.5 text-right font-mono text-slate-300">{formatBytes(c.total_bytes ?? 0)}</td>
                              <td className="py-1.5 text-right font-mono text-slate-400">
                                {c.duration !== undefined ? `${c.duration.toFixed(2)}s` : '—'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Section 3 & 4: TCP Diagnostics + DNS/TLS Audit */}
                <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                  <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4">
                    <div className="flex items-center gap-2">
                      <Activity className="h-4 w-4 text-cyan-400" />
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                        Timing &amp; TCP Diagnostics
                      </h4>
                    </div>
                    <div className="mt-3 grid grid-cols-3 gap-2 text-xs">
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">Retransmissions</div>
                        <div className="mt-0.5 font-mono text-base font-semibold text-slate-100">
                          {report.diagnostics.tcp_retransmissions}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">Dup ACKs</div>
                        <div className="mt-0.5 font-mono text-base font-semibold text-slate-100">
                          {report.diagnostics.tcp_duplicate_acks}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">Zero Windows</div>
                        <div className="mt-0.5 font-mono text-base font-semibold text-slate-100">
                          {report.diagnostics.tcp_zero_windows}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">SYN / SYN-ACK</div>
                        <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                          {report.diagnostics.tcp_syns} / {report.diagnostics.tcp_synacks}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">RST / FIN Ratio</div>
                        <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                          {report.diagnostics.rst_fin_ratio.toFixed(2)}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">Avg RTT</div>
                        <div className="mt-0.5 font-mono text-sm font-semibold text-slate-100">
                          {report.diagnostics.avg_rtt_ms !== null ? `${report.diagnostics.avg_rtt_ms.toFixed(1)} ms` : '—'}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      DNS, TLS &amp; Decryption Audit
                    </h4>
                    <div className="mt-3 grid grid-cols-3 gap-2 text-xs">
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">DNS Queries</div>
                        <div className="mt-0.5 font-mono text-base font-semibold text-slate-100">
                          {report.applications.dns_total_queries}
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">NXDOMAIN Ratio</div>
                        <div className="mt-0.5 font-mono text-base font-semibold text-slate-100">
                          {(report.applications.dns_nxdomain_ratio * 100).toFixed(1)}%
                        </div>
                      </div>
                      <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                        <div className="text-[10px] text-slate-400">High-Entropy DNS</div>
                        <div className="mt-0.5 font-mono text-base font-semibold text-slate-100">
                          {report.applications.dns_high_entropy_count}
                        </div>
                      </div>
                    </div>
                    <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                      <span>Max DNS len: <strong className="text-slate-200">{report.applications.dns_max_query_len}</strong></span>
                      <span>•</span>
                      <span>TLS SNIs: <strong className="text-slate-200">{report.applications.tls_sni_hosts.length}</strong></span>
                      <span>•</span>
                      <span>Mask Auth &amp; Cookies: <strong className="text-emerald-300">{report.applications.redact_sensitive_headers ? 'ON' : 'OFF'}</strong></span>
                    </div>
                    {report.applications.tls_sni_hosts.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {report.applications.tls_sni_hosts.slice(0, 6).map((h) => (
                          <span
                            key={h.server_name}
                            className="rounded border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 font-mono text-[10px] text-violet-200"
                          >
                            {h.server_name} ({h.count})
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                {/* Section 5: MITRE-tagged Findings */}
                <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="h-4 w-4 text-rose-400" />
                      <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                        Hybrid Threat Findings ({report.findings.length})
                      </h4>
                    </div>
                  </div>
                  {report.findings.length === 0 ? (
                    <div className="mt-3 rounded-lg border border-emerald-500/20 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
                      No rule or ML threat findings were triggered for this capture.
                    </div>
                  ) : (
                    <div className="mt-3 space-y-2.5">
                      {report.findings.map((f) => (
                        <div
                          key={f.alert_id}
                          className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5 transition hover:border-slate-700"
                        >
                          <div className="flex flex-wrap items-start justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <SeverityBadge severity={f.severity} />
                              <span className="text-sm font-semibold text-slate-100">{f.title}</span>
                              <span className="rounded border border-violet-500/30 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-200">
                                {f.mitre_technique_id} • {f.mitre_tactic}
                              </span>
                              {f.count > 1 && (
                                <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                  ×{f.count}
                                </span>
                              )}
                            </div>
                            <button
                              onClick={() => onOpenInspectorFilter(f.inspector_filter)}
                              className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] font-semibold text-cyan-200 transition hover:bg-cyan-500/25"
                            >
                              <ExternalLink className="h-3 w-3" /> Open in Deep Inspector
                            </button>
                          </div>
                          <p className="mt-1.5 text-xs text-slate-300">{f.explanation}</p>
                          <div className="mt-2 flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
                            <span>Src: {f.src_ip}</span>
                            {f.dst_ip && <span>Dst: {f.dst_ip}{f.dst_port ? `:${f.dst_port}` : ''}</span>}
                            <span>Filter: <span className="text-cyan-300">{f.inspector_filter}</span></span>
                          </div>
                          {f.remediation?.commands?.linux_ufw && (
                            <div className="mt-2 flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 font-mono text-[11px] text-emerald-300">
                              <span className="truncate">{f.remediation.commands.linux_ufw}</span>
                              <button
                                onClick={() => copyText(`rem-${f.alert_id}`, f.remediation.commands?.linux_ufw || '')}
                                className="shrink-0 rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-white"
                                title="Copy remediation command"
                              >
                                {copiedKey === `rem-${f.alert_id}` ? (
                                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" />
                                )}
                              </button>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </Panel>

          <SlideOverDrawer
            open={advancedOpen}
            onClose={() => setAdvancedOpen(false)}
            title="Advanced Forensic Details"
            subtitle={report ? `${report.integrity.file_name} (Session #${report.session_id})` : ''}
          >
            {report && (
              <div className="space-y-4">
                <div>
                  <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">Raw capinfos</h4>
                  <pre className="max-h-60 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
                    {report.integrity.capinfos_raw || 'capinfos output unavailable.'}
                  </pre>
                </div>
                <div>
                  <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">Full JSON Report</h4>
                  <pre className="max-h-96 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-cyan-200">
                    {JSON.stringify(report, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </SlideOverDrawer>
        </div>
      )}
    </div>
  );
};
