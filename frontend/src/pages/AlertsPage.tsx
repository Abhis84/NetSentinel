import React, { useEffect, useState } from 'react';
import { RefreshCw, Save, Search } from 'lucide-react';
import { api } from '../api/client';
import type { AlertRecord, AlertStatus, CaptureSession, FlowRecord } from '../types/api';
import {
  formatDateTime,
  Panel,
  SeverityBadge,
  SlideOverDrawer,
  SourceBadge,
  StatusBadge,
} from '../components/ui';

const STATUS_OPTIONS: AlertStatus[] = ['New', 'Investigating', 'Resolved', 'False Positive'];

interface Props {
  sessions: CaptureSession[];
  selectedSessionId: number | null;
  onRefreshGlobal: () => void;
}

export const AlertsPage: React.FC<Props> = ({ sessions, selectedSessionId, onRefreshGlobal }) => {
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState('all');
  const [status, setStatus] = useState('all');
  const [alertType, setAlertType] = useState('all');
  const [search, setSearch] = useState('');
  const [activeAlert, setActiveAlert] = useState<AlertRecord | null>(null);
  const [linkedFlow, setLinkedFlow] = useState<FlowRecord | null>(null);
  const [notesDraft, setNotesDraft] = useState('');
  const [saving, setSaving] = useState(false);

  const loadAlerts = async () => {
    try {
      const res = await api.alerts({
        session_id: selectedSessionId,
        severity,
        status,
        alert_type: alertType,
        search,
        limit: 150,
      });
      setAlerts(res.items);
      setTotal(res.total);
    } catch {
      // ignore transient error
    }
  };

  useEffect(() => {
    loadAlerts();
  }, [selectedSessionId, severity, status, alertType]);

  const openDetail = async (alert: AlertRecord) => {
    setActiveAlert(alert);
    setNotesDraft(alert.analyst_notes || '');
    setLinkedFlow(null);
    try {
      const detail = await api.alertDetail(alert.id);
      setActiveAlert(detail.alert);
      setNotesDraft(detail.alert.analyst_notes || '');
      setLinkedFlow(detail.flow);
    } catch {
      // fallback to summary alert
    }
  };

  const updateAlert = async (id: number, payload: { status?: AlertStatus; analyst_notes?: string }) => {
    setSaving(true);
    try {
      const updated = await api.patchAlert(id, payload);
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      if (activeAlert?.id === id) setActiveAlert(updated);
      onRefreshGlobal();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      <Panel
        title="Alerts & Analyst Triage Queue"
        subtitle={`${total} matching alert(s)`}
        action={
          <button
            onClick={loadAlerts}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/70 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        }
      >
        <div className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
          <div className="relative lg:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadAlerts()}
              placeholder="Search title, explanation, or IP..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">Severity: All</option>
            {['Critical', 'High', 'Medium', 'Low'].map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>

          <select
            value={alertType}
            onChange={(e) => setAlertType(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">Type: All</option>
            {['PortScan', 'SYNFlood', 'DoS', 'DNSAnomaly', 'AnomalousTraffic'].map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>

          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="all">Status: All</option>
            {STATUS_OPTIONS.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400">
              <tr className="border-b border-slate-800">
                <th className="px-3 py-2 font-medium">Severity</th>
                <th className="px-3 py-2 font-medium">Alert</th>
                <th className="px-3 py-2 font-medium">Source → Target</th>
                <th className="px-3 py-2 font-medium">Engine</th>
                <th className="px-3 py-2 font-medium">RF / IF Score</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {alerts.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => openDetail(a)}
                  className="cursor-pointer transition hover:bg-slate-800/50"
                >
                  <td className="px-3 py-2.5"><SeverityBadge severity={a.severity} /></td>
                  <td className="px-3 py-2.5">
                    <div className="font-medium text-slate-100">{a.title}</div>
                    <div className="max-w-md truncate text-[11px] text-slate-400">{a.explanation}</div>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-slate-300">
                    {a.src_ip} <span className="text-slate-600">→</span> {a.dst_ip || '—'}
                  </td>
                  <td className="px-3 py-2.5"><SourceBadge source={a.detection_source} /></td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px]">
                    <div className="text-cyan-300">
                      RF: {a.rf_confidence !== undefined && a.rf_confidence !== null ? `${(a.rf_confidence * 100).toFixed(0)}%` : '—'}
                    </div>
                    <div className="text-violet-300">
                      IF: {a.if_anomaly_score !== undefined && a.if_anomaly_score !== null ? a.if_anomaly_score.toFixed(2) : '—'}
                    </div>
                  </td>
                  <td className="px-3 py-2.5"><StatusBadge status={a.status} /></td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-slate-400">
                    {formatDateTime(a.timestamp)}
                  </td>
                </tr>
              ))}
              {alerts.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-500">
                    No alerts match these filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      <SlideOverDrawer
        open={Boolean(activeAlert)}
        onClose={() => setActiveAlert(null)}
        title={activeAlert?.title || 'Alert Detail'}
        subtitle={activeAlert ? `Alert #${activeAlert.id} · ${formatDateTime(activeAlert.timestamp)}` : ''}
      >
        {activeAlert && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={activeAlert.severity} />
              <SourceBadge source={activeAlert.detection_source} />
              <StatusBadge status={activeAlert.status} />
              <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                Score: {(activeAlert.composite_score * 100).toFixed(1)}%
              </span>
            </div>

            <div className="rounded-lg border border-cyan-500/25 bg-cyan-500/10 p-3">
              <h4 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-cyan-300">
                Why This Was Flagged
              </h4>
              <p className="leading-relaxed text-slate-100">{activeAlert.explanation}</p>
            </div>

            {/* Scores */}
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <div className="text-[10px] uppercase tracking-wider text-slate-500">Random Forest</div>
                <div className="mt-1 font-mono text-sm font-semibold text-cyan-300">{activeAlert.rf_prediction || '—'}</div>
                <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div className="h-full rounded-full bg-cyan-400" style={{ width: `${(activeAlert.rf_confidence ?? 0) * 100}%` }} />
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-400">
                  Confidence: {((activeAlert.rf_confidence ?? 0) * 100).toFixed(1)}%
                </div>
              </div>
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <div className="text-[10px] uppercase tracking-wider text-slate-500">Isolation Forest</div>
                <div className="mt-1 font-mono text-sm font-semibold text-violet-300">
                  {(activeAlert.if_anomaly_score ?? 0).toFixed(3)}
                </div>
                <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div className="h-full rounded-full bg-violet-400" style={{ width: `${(activeAlert.if_anomaly_score ?? 0) * 100}%` }} />
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-400">Threshold: 0.62</div>
              </div>
            </div>

            {/* Triage controls */}
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Triage Status</h4>
              <div className="flex flex-wrap gap-2">
                {STATUS_OPTIONS.map((st) => (
                  <button
                    key={st}
                    disabled={saving}
                    onClick={() => updateAlert(activeAlert.id, { status: st })}
                    className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                      activeAlert.status === st
                        ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200'
                        : 'border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>

              <h4 className="mb-1.5 mt-4 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Analyst Notes</h4>
              <textarea
                rows={3}
                value={notesDraft}
                onChange={(e) => setNotesDraft(e.target.value)}
                placeholder="Document investigation findings, containment action, or false-positive reasoning…"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 p-2.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
              <button
                disabled={saving}
                onClick={() => updateAlert(activeAlert.id, { analyst_notes: notesDraft })}
                className="mt-2 inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" /> Save Notes
              </button>
            </div>

            {linkedFlow && (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Linked Flow #{linkedFlow.id} ({linkedFlow.packet_count} pkts, {linkedFlow.byte_count} B)
                </h4>
                <pre className="max-h-48 overflow-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
                  {JSON.stringify(linkedFlow.features, null, 2)}
                </pre>
              </div>
            )}

            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Detection Evidence JSON</h4>
              <pre className="max-h-56 overflow-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
                {JSON.stringify(activeAlert.evidence || {}, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </SlideOverDrawer>
    </div>
  );
};
