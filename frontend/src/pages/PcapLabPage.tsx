import React, { useEffect, useRef, useState } from 'react';
import { FileUp, Play, Square, Upload } from 'lucide-react';
import { api } from '../api/client';
import type { PcapFileInfo, ReplayState } from '../types/api';
import { formatBytes, formatDateTime, Panel } from '../components/ui';

interface Props {
  replayState: ReplayState | null;
  onReplayStarted: (sessionId: number) => void;
  onRefresh: () => void;
}

export const PcapLabPage: React.FC<Props> = ({ replayState, onReplayStarted, onRefresh }) => {
  const [files, setFiles] = useState<PcapFileInfo[]>([]);
  const [speed, setSpeed] = useState<number>(5);
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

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

  const handleUpload = async (file: File) => {
    setError(null);
    setUploadResult(null);
    setUploading(true);
    try {
      const res = await api.uploadPcap(file);
      setUploadResult(
        `Analyzed "${res.original_file}" → ${res.packet_count} packets, ${res.flow_count} flows, ${res.alert_count} alerts (Session #${res.session_id}).`
      );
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
          <div className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
            {uploadResult}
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
    </div>
  );
};
