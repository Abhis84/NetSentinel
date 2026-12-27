import React, { useEffect, useRef, useState } from 'react';
import { Cpu, RefreshCw, Upload } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../api/client';
import type { MLStatus } from '../types/api';
import { formatDateTime, KpiCard, Panel } from '../components/ui';

export const MlInsightsPage: React.FC = () => {
  const [status, setStatus] = useState<MLStatus | null>(null);
  const [retraining, setRetraining] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const csvRef = useRef<HTMLInputElement>(null);

  const load = async () => {
    try {
      const res = await api.mlStatus();
      setStatus(res);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleRetrain = async () => {
    setRetraining(true);
    setMessage(null);
    try {
      await api.retrainML(500, 0.08);
      setMessage('Retrained Random Forest & Isolation Forest on fresh synthetic bootstrap split.');
      await load();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Retrain failed');
    } finally {
      setRetraining(false);
    }
  };

  const handleCsvUpload = async (file: File) => {
    setRetraining(true);
    setMessage(null);
    try {
      await api.retrainMLCsv(file);
      setMessage(`Retrained models on external dataset: ${file.name}`);
      await load();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'CSV training failed');
    } finally {
      setRetraining(false);
    }
  };

  const m = status?.metrics;
  const cm = m?.confusion_matrix;
  const importances = (m?.feature_importances || []).slice(0, 12);

  return (
    <div className="space-y-4">
      {/* Honest dataset badge */}
      <div
        className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs ${
          m?.is_synthetic
            ? 'border-amber-500/35 bg-amber-500/10 text-amber-200'
            : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200'
        }`}
      >
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 shrink-0" />
          <div>
            <strong>{m?.is_synthetic ? 'Synthetic Bootstrap Model Active' : 'External Dataset Model Active'}</strong>
            <div className="text-[11px] opacity-85">
              {m?.warning || 'Metrics computed on held-out test split with StandardScaler fit strictly on training data.'}
            </div>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            ref={csvRef}
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleCsvUpload(f);
              e.target.value = '';
            }}
          />
          <button
            disabled={retraining}
            onClick={() => csvRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-current/30 px-3 py-1.5 text-xs font-medium hover:bg-white/10 disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" /> Import CSV (CIC-IDS2017 / UNSW-NB15)
          </button>
          <button
            disabled={retraining}
            onClick={handleRetrain}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${retraining ? 'animate-spin' : ''}`} />
            {retraining ? 'Retraining…' : 'One-Click Retrain'}
          </button>
        </div>
      </div>

      {message && (
        <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-100">
          {message}
        </div>
      )}

      {/* KPIs */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard label="RF Accuracy" value={m?.rf_accuracy !== undefined ? `${(m.rf_accuracy * 100).toFixed(2)}%` : '—'} sublabel={`Train ${m?.train_count ?? 0} / Test ${m?.test_count ?? 0}`} accent="cyan" />
        <KpiCard label="Macro Precision" value={m?.rf_precision_macro !== undefined ? `${(m.rf_precision_macro * 100).toFixed(2)}%` : '—'} sublabel="5-class macro avg" accent="emerald" />
        <KpiCard label="Macro Recall" value={m?.rf_recall_macro !== undefined ? `${(m.rf_recall_macro * 100).toFixed(2)}%` : '—'} sublabel="5-class macro avg" accent="sky" />
        <KpiCard label="Macro F1 Score" value={m?.rf_f1_macro !== undefined ? `${(m.rf_f1_macro * 100).toFixed(2)}%` : '—'} sublabel={`IF contam: ${m?.if_contamination ?? 0.08}`} accent="violet" />
      </div>

      {/* Confusion matrix + Feature importances */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel title="Confusion Matrix (Held-Out Test Split)" subtitle="Rows = True class · Columns = Predicted class">
          {cm && cm.labels.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-center font-mono text-xs">
                <thead>
                  <tr>
                    <th className="p-2 text-left text-[10px] text-slate-500">True \ Pred</th>
                    {cm.labels.map((lbl) => (
                      <th key={lbl} className="p-2 text-[10px] font-medium text-slate-300">{lbl}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {cm.matrix.map((row, rIdx) => {
                    const rowMax = Math.max(...row, 1);
                    return (
                      <tr key={cm.labels[rIdx]}>
                        <td className="p-2 text-left text-[11px] font-medium text-slate-300">{cm.labels[rIdx]}</td>
                        {row.map((val, cIdx) => {
                          const intensity = val / rowMax;
                          const isDiag = rIdx === cIdx;
                          const bg = isDiag
                            ? `rgba(34, 211, 238, ${0.1 + intensity * 0.55})`
                            : val > 0
                              ? `rgba(244, 63, 94, ${0.15 + intensity * 0.5})`
                              : 'rgba(15, 23, 42, 0.5)';
                          return (
                            <td
                              key={cIdx}
                              className="border border-slate-800/80 p-2.5 text-slate-100"
                              style={{ backgroundColor: bg }}
                            >
                              {val}
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-12 text-center text-xs text-slate-500">No confusion matrix available yet.</div>
          )}
        </Panel>

        <Panel title="Top Feature Importances (Random Forest)" subtitle={`${status?.feature_count ?? 32} shared features synced via feature_columns.json`}>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={importances} layout="vertical" margin={{ top: 4, right: 16, left: 40, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis type="category" dataKey="feature" stroke="#94a3b8" tick={{ fontSize: 10 }} width={135} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', fontSize: '12px' }}
                />
                <Bar dataKey="importance" fill="#818cf8" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      {/* Model Runs History */}
      <Panel title="Model Training History" subtitle="Persisted in SQLite model_runs table">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3 font-medium">Run</th>
                <th className="py-2 pr-3 font-medium">Dataset Source</th>
                <th className="py-2 pr-3 font-medium">Samples</th>
                <th className="py-2 pr-3 font-medium">Accuracy</th>
                <th className="py-2 pr-3 font-medium">Macro F1</th>
                <th className="py-2 pr-3 font-medium">Trained At</th>
                <th className="py-2 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {(status?.runs || []).map((r) => (
                <tr key={r.id}>
                  <td className="py-2 pr-3 text-slate-300">#{r.id}</td>
                  <td className="py-2 pr-3 font-sans text-slate-200">
                    {r.dataset_source}{' '}
                    {r.is_synthetic && (
                      <span className="ml-1 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300">synthetic</span>
                    )}
                  </td>
                  <td className="py-2 pr-3 text-slate-300">{r.sample_count}</td>
                  <td className="py-2 pr-3 text-cyan-300">{(r.rf_accuracy * 100).toFixed(2)}%</td>
                  <td className="py-2 pr-3 text-violet-300">{(r.rf_f1_macro * 100).toFixed(2)}%</td>
                  <td className="py-2 pr-3 text-slate-400">{formatDateTime(r.trained_at)}</td>
                  <td className="py-2">
                    {r.is_active ? (
                      <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-emerald-300">Active</span>
                    ) : (
                      <span className="text-slate-500">Archived</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
};
