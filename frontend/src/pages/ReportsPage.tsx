import React, { useEffect, useState } from 'react';
import { Download, FileJson, FileSpreadsheet, FileText } from 'lucide-react';
import { api } from '../api/client';
import type { CaptureSession, ExportLogItem } from '../types/api';
import { formatBytes, formatDateTime, Panel } from '../components/ui';

interface Props {
  sessions: CaptureSession[];
}

export const ReportsPage: React.FC<Props> = ({ sessions }) => {
  const [sessionId, setSessionId] = useState<string>('');
  const [severity, setSeverity] = useState('all');
  const [status, setStatus] = useState('all');
  const [history, setHistory] = useState<ExportLogItem[]>([]);
  const [exporting, setExporting] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const loadHistory = async () => {
    try {
      const res = await api.exportHistory();
      setHistory(res.items);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleExport = async (format: 'csv' | 'json' | 'pdf') => {
    setExporting(format);
    setMessage(null);
    try {
      const res = await api.exportReport({
        format,
        session_id: sessionId ? Number(sessionId) : null,
        severity,
        status,
      });
      setMessage(`Exported ${res.filename} (${res.format.toUpperCase()}).`);
      await loadHistory();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Export failed');
    } finally {
      setExporting(null);
    }
  };

  return (
    <div className="space-y-4">
      <Panel
        title="Generate Incident Report"
        subtitle="Includes executive summary, session metadata, severity breakdown, suspicious IPs, alert log, ML metrics, and mitigations"
      >
        <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
          <select
            value={sessionId}
            onChange={(e) => setSessionId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Capture Sessions</option>
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} {s.name} ({s.alert_count} alerts)
              </option>
            ))}
          </select>

          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
          >
            <option value="all">Severity: All</option>
            {['Critical', 'High', 'Medium', 'Low'].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>

          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
          >
            <option value="all">Triage Status: All</option>
            {['New', 'Investigating', 'Resolved', 'False Positive'].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <button
            disabled={Boolean(exporting)}
            onClick={() => handleExport('pdf')}
            className="flex items-center justify-center gap-2 rounded-xl border border-rose-500/35 bg-rose-500/15 px-4 py-3 text-sm font-semibold text-rose-100 transition hover:bg-rose-500/25 disabled:opacity-50"
          >
            <FileText className="h-4 w-4" />
            {exporting === 'pdf' ? 'Building PDF…' : 'Export PDF Report'}
          </button>

          <button
            disabled={Boolean(exporting)}
            onClick={() => handleExport('csv')}
            className="flex items-center justify-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/15 px-4 py-3 text-sm font-semibold text-emerald-100 transition hover:bg-emerald-500/25 disabled:opacity-50"
          >
            <FileSpreadsheet className="h-4 w-4" />
            {exporting === 'csv' ? 'Exporting CSV…' : 'Export CSV Alerts'}
          </button>

          <button
            disabled={Boolean(exporting)}
            onClick={() => handleExport('json')}
            className="flex items-center justify-center gap-2 rounded-xl border border-cyan-500/35 bg-cyan-500/15 px-4 py-3 text-sm font-semibold text-cyan-100 transition hover:bg-cyan-500/25 disabled:opacity-50"
          >
            <FileJson className="h-4 w-4" />
            {exporting === 'json' ? 'Exporting JSON…' : 'Export JSON Bundle'}
          </button>
        </div>

        {message && (
          <div className="mt-3 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-100">
            {message}
          </div>
        )}
      </Panel>

      <Panel title="Export History" subtitle="All generated reports logged in SQLite export_logs">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3 font-medium">File Name</th>
                <th className="py-2 pr-3 font-medium">Format</th>
                <th className="py-2 pr-3 font-medium">Alerts</th>
                <th className="py-2 pr-3 font-medium">Size</th>
                <th className="py-2 pr-3 font-medium">Created</th>
                <th className="py-2 font-medium">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {history.map((item) => (
                <tr key={item.id} className="hover:bg-slate-800/40">
                  <td className="py-2 pr-3 font-mono text-slate-200">{item.file_name}</td>
                  <td className="py-2 pr-3 uppercase text-cyan-300">{item.format}</td>
                  <td className="py-2 pr-3 font-mono text-slate-300">{item.record_count}</td>
                  <td className="py-2 pr-3 font-mono text-slate-400">{formatBytes(item.file_size_bytes)}</td>
                  <td className="py-2 pr-3 font-mono text-slate-400">{formatDateTime(item.created_at)}</td>
                  <td className="py-2">
                    <a
                      href={`/api/reports/download/${item.id}`}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-700"
                    >
                      <Download className="h-3 w-3" /> Save
                    </a>
                  </td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No reports exported yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
};
