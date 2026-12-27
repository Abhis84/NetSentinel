import React, { useEffect, useState } from 'react';
import { Eye, RefreshCw, ShieldCheck, X } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../api/client';
import type { IPTag, SuspiciousIPRecord } from '../types/api';
import { formatBytes, formatDateTime, IPTagBadge, Panel } from '../components/ui';

export const SuspiciousIpsPage: React.FC = () => {
  const [ips, setIps] = useState<SuspiciousIPRecord[]>([]);
  const [topTalkers, setTopTalkers] = useState<SuspiciousIPRecord[]>([]);
  const [tagFilter, setTagFilter] = useState('all');
  const [scopeFilter, setScopeFilter] = useState('all');
  const [sort, setSort] = useState('risk');

  const load = async () => {
    try {
      const res = await api.ips({ tag: tagFilter, scope: scopeFilter, sort });
      setIps(res.items);
      setTopTalkers(res.top_talkers);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    load();
  }, [tagFilter, scopeFilter, sort]);

  const setTag = async (ip: string, tag: IPTag) => {
    const updated = await api.patchIp(ip, { tag });
    setIps((prev) => prev.map((r) => (r.ip === ip ? updated : r)));
  };

  return (
    <div className="space-y-4">
      <Panel title="Top Talkers (by Bytes Transferred)" subtitle="Highest-volume endpoints across recorded captures">
        <div className="h-56 w-full">
          {topTalkers.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={topTalkers.slice(0, 8)} margin={{ top: 8, right: 16, left: -8, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="ip" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip
                  formatter={(v: number) => [formatBytes(v), 'Bytes']}
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', fontSize: '12px' }}
                />
                <Bar dataKey="total_bytes" fill="#22d3ee" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="flex h-full items-center justify-center text-xs text-slate-500">No IP traffic yet.</div>
          )}
        </div>
      </Panel>

      <Panel
        title="Suspicious IP Risk Profiles"
        subtitle="Risk scores (0–100), targeted ports, private/public classification, and manual tagging"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <select value={tagFilter} onChange={(e) => setTagFilter(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200">
              <option value="all">Tag: All</option>
              <option value="watchlist">Watchlist</option>
              <option value="allowlist">Allowlist</option>
              <option value="none">Untagged</option>
            </select>
            <select value={scopeFilter} onChange={(e) => setScopeFilter(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200">
              <option value="all">Scope: All</option>
              <option value="private">Private</option>
              <option value="public">Public</option>
              <option value="loopback">Loopback</option>
            </select>
            <select value={sort} onChange={(e) => setSort(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200">
              <option value="risk">Sort: Risk Score</option>
              <option value="alerts">Sort: Alert Count</option>
              <option value="packets">Sort: Packets</option>
              <option value="last_seen">Sort: Last Seen</option>
            </select>
            <button onClick={load} className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700">
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        }
      >
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400">
              <tr className="border-b border-slate-800">
                <th className="px-3 py-2 font-medium">IP Address</th>
                <th className="px-3 py-2 font-medium">Scope</th>
                <th className="px-3 py-2 font-medium">Risk (0–100)</th>
                <th className="px-3 py-2 font-medium">Alerts / Pkts</th>
                <th className="px-3 py-2 font-medium">Targeted Ports</th>
                <th className="px-3 py-2 font-medium">Tag</th>
                <th className="px-3 py-2 font-medium">First / Last Seen</th>
                <th className="px-3 py-2 font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {ips.map((row) => (
                <tr key={row.ip} className="hover:bg-slate-800/40">
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-100">{row.ip}</td>
                  <td className="px-3 py-2 capitalize text-slate-400">{row.ip_scope}</td>
                  <td className="px-3 py-2">
                    <div className="flex items-center gap-2">
                      <div className="h-2 w-20 overflow-hidden rounded-full bg-slate-800">
                        <div
                          className={`h-full rounded-full ${
                            row.risk_score >= 70 ? 'bg-rose-500' : row.risk_score >= 40 ? 'bg-amber-400' : 'bg-emerald-400'
                          }`}
                          style={{ width: `${Math.min(100, row.risk_score)}%` }}
                        />
                      </div>
                      <span className="font-mono font-medium text-slate-200">{row.risk_score.toFixed(1)}</span>
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">
                    {row.alert_count} <span className="text-slate-600">/</span> {row.total_packets}
                  </td>
                  <td className="px-3 py-2">
                    <div className="flex max-w-[200px] flex-wrap gap-1">
                      {row.targeted_ports.slice(0, 6).map((port) => (
                        <span key={port} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                          {port}
                        </span>
                      ))}
                      {row.targeted_ports.length > 6 && (
                        <span className="text-[10px] text-slate-500">+{row.targeted_ports.length - 6}</span>
                      )}
                      {row.targeted_ports.length === 0 && <span className="text-slate-600">—</span>}
                    </div>
                  </td>
                  <td className="px-3 py-2"><IPTagBadge tag={row.tag} /></td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-[10px] text-slate-400">
                    <div>{formatDateTime(row.first_seen)}</div>
                    <div className="text-slate-500">{formatDateTime(row.last_seen)}</div>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2">
                    <div className="flex gap-1">
                      <button
                        title="Add to Watchlist"
                        onClick={() => setTag(row.ip, 'watchlist')}
                        className="rounded border border-rose-500/30 bg-rose-500/10 p-1 text-rose-300 hover:bg-rose-500/20"
                      >
                        <Eye className="h-3.5 w-3.5" />
                      </button>
                      <button
                        title="Add to Allowlist"
                        onClick={() => setTag(row.ip, 'allowlist')}
                        className="rounded border border-emerald-500/30 bg-emerald-500/10 p-1 text-emerald-300 hover:bg-emerald-500/20"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                      </button>
                      {row.tag !== 'none' && (
                        <button
                          title="Clear tag"
                          onClick={() => setTag(row.ip, 'none')}
                          className="rounded border border-slate-700 bg-slate-800 p-1 text-slate-300 hover:bg-slate-700"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {ips.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-500">
                    No IP profiles match your filters.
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
