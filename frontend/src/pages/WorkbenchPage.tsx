import React, { useEffect, useState } from 'react';
import {
  Activity,
  Code2,
  Download,
  FileCode,
  GitMerge,
  Globe,
  KeyRound,
  Palette,
  Play,
  Plus,
  RefreshCw,
  Save,
  Settings,
  Terminal,
  Trash2,
} from 'lucide-react';
import {
  Bar,
  CartesianGrid,
  ComposedChart,
  Line,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Panel } from '../components/ui';

type WTab = 'tools' | 'graphs' | 'telecom' | 'keys' | 'profiles' | 'coloring' | 'lua' | 'theme';

interface SessionItem {
  id: number;
  name: string;
  source_type: string;
  packet_count: number;
}

interface Props {
  sessions: SessionItem[];
  selectedSessionId: number | null;
  onSessionChange: (id: number | null) => void;
  onRefresh: () => void;
  themeMode: string;
  colorblind: boolean;
  iconScale: number;
  contrast: number;
  onThemeChange: (opts: { mode?: string; colorblind?: boolean; iconScale?: number; contrast?: number }) => void;
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
    throw new Error(err.detail || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const WorkbenchPage: React.FC<Props> = ({
  sessions,
  selectedSessionId,
  onSessionChange,
  onRefresh,
  themeMode,
  colorblind,
  iconScale,
  contrast,
  onThemeChange,
}) => {
  const [tab, setTab] = useState<WTab>('tools');
  const [activeSid, setActiveSid] = useState<number | null>(selectedSessionId || sessions[0]?.id || null);
  const [msg, setMsg] = useState<string | null>(null);

  // CLI Inventory + Processes + GeoIP
  const [cliInv, setCliInv] = useState<{
    available_count: number;
    total_count: number;
    geoip_ready: boolean;
    utilities: Array<{ name: string; available: boolean; path: string | null; version: string | null }>;
    platform_notes: Record<string, string>;
  } | null>(null);
  const [processes, setProcesses] = useState<Array<{ protocol?: string; state?: string; local?: string; peer?: string; process?: string; pid?: number | null }>>([]);
  const [capinfosText, setCapinfosText] = useState('');
  const [editOp, setEditOp] = useState('strip_metadata');
  const [editParam, setEditParam] = useState('');
  const [mergeIds, setMergeIds] = useState<number[]>([]);
  const [hexDump, setHexDump] = useState(
    '0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00\n0010  00 28 00 01 00 00 40 06 a5 fb c0 a8 0a 0e 0a 0a\n0020  00 14 88 c1 00 50 00 00 03 e8 00 00 00 00 50 02\n0030  20 00 0e d5 00 00'
  );
  const [geoInput, setGeoInput] = useState('8.8.8.8, 1.1.1.1');
  const [geoOutput, setGeoOutput] = useState('');

  // Graphs
  const [ioPoints, setIoPoints] = useState<Array<{ time: number; frames: number; bytes: number; sma: number; ewma: number }>>([]);
  const [ioInterval, setIoInterval] = useState(1);
  const [ioFilter, setIoFilter] = useState('');
  const [scatterPts, setScatterPts] = useState<Array<{ frame: number; time: number; length: number; delta_ms: number; protocol: string }>>([]);
  const [tcpPts, setTcpPts] = useState<Array<{ time: number; seq: number; ack: number; window: number; rtt_ms: number | null }>>([]);
  const [checksums, setChecksums] = useState<{ good: number; bad: number; unverified: number } | null>(null);

  // Telecom / Enterprise stats
  const [statCatalog, setStatCatalog] = useState<Array<{ key: string; label: string; category: string; tap: string }>>([]);
  const [statKey, setStatKey] = useState('dhcp');
  const [statOutput, setStatOutput] = useState('');
  const [objProto, setObjProto] = useState('http');
  const [objResult, setObjResult] = useState<string>('');

  // Keys, Filters, Profiles, UAT, JSONC, Lua
  const [keys, setKeys] = useState<Array<{ id: number; protocol: string; name: string; key_type: string; key_value_masked: string; enabled: boolean }>>([]);
  const [newKey, setNewKey] = useState({ protocol: 'tls', name: '', key_type: 'keylog_file', key_value: '' });
  const [filters, setFilters] = useState<Array<{ id: number; name: string; expression: string; is_macro: boolean }>>([]);
  const [newFilter, setNewFilter] = useState({ name: '', expression: '', is_macro: false });

  const [profiles, setProfiles] = useState<Array<{ id: number; name: string; parent_name: string | null; is_active: boolean; auto_switch_rule: string }>>([]);
  const [newProfile, setNewProfile] = useState({ name: '', parent_name: '', auto_switch_rule: '' });
  const [uats, setUats] = useState<Array<{ id: number; table_name: string; key: string; value: string; comment: string }>>([]);
  const [newUat, setNewUat] = useState({ table_name: 'decode_as', key: '', value: '', comment: '' });

  const [coloringJsonc, setColoringJsonc] = useState('');
  const [themeJsonc, setThemeJsonc] = useState('');

  const [luaScripts, setLuaScripts] = useState<Array<{ id: number; name: string; file_name: string; description: string; code: string }>>([]);
  const [luaName, setLuaName] = useState('hello_tap');
  const [luaCode, setLuaCode] = useState('-- NetSentinel TShark Lua Tap Example\nlocal count = 0\nlocal tap = Listener.new(nil, "tcp")\nfunction tap.packet(pinfo, tvb)\n  count = count + 1\nend\nfunction tap.draw()\n  print("TCP packets inspected by Lua: " .. count)\nend\n');
  const [luaOutput, setLuaOutput] = useState('');

  useEffect(() => {
    if (!activeSid && sessions.length > 0) setActiveSid(sessions[0].id);
  }, [sessions]);

  useEffect(() => {
    if (tab === 'tools') {
      fetchJson<typeof cliInv>('/api/suite/cli-inventory').then(setCliInv).catch(() => {});
      fetchJson<{ items: typeof processes }>('/api/suite/processes').then((r) => setProcesses(r.items)).catch(() => {});
    } else if (tab === 'graphs' && activeSid) {
      loadGraphs();
    } else if (tab === 'telecom') {
      fetchJson<{ modules: typeof statCatalog }>('/api/suite/stats/catalog').then((r) => setStatCatalog(r.modules)).catch(() => {});
      if (activeSid) {
        fetchJson<{ raw: string }>(`/api/suite/stats/${statKey}?session_id=${activeSid}`).then((r) => setStatOutput(r.raw)).catch((e) => setStatOutput(String(e)));
      }
    } else if (tab === 'keys') {
      fetchJson<{ items: typeof keys }>('/api/suite/decryption-keys').then((r) => setKeys(r.items)).catch(() => {});
      fetchJson<{ items: typeof filters }>('/api/suite/filters').then((r) => setFilters(r.items)).catch(() => {});
    } else if (tab === 'profiles') {
      fetchJson<{ items: typeof profiles }>('/api/suite/profiles').then((r) => setProfiles(r.items)).catch(() => {});
      fetchJson<{ items: typeof uats }>('/api/suite/uat').then((r) => setUats(r.items)).catch(() => {});
    } else if (tab === 'coloring') {
      fetchJson<{ content: string }>('/api/suite/coloring-rules').then((r) => setColoringJsonc(r.content)).catch(() => {});
    } else if (tab === 'lua') {
      fetchJson<{ items: typeof luaScripts }>('/api/suite/lua').then((r) => setLuaScripts(r.items)).catch(() => {});
    } else if (tab === 'theme') {
      fetchJson<{ content: string }>('/api/suite/theme').then((r) => setThemeJsonc(r.content)).catch(() => {});
    }
  }, [tab, activeSid, statKey]);

  const loadGraphs = async () => {
    if (!activeSid) return;
    const [io, pl, cs] = await Promise.all([
      fetchJson<{ points: typeof ioPoints }>(`/api/suite/io-graph?session_id=${activeSid}&interval=${ioInterval}&filter=${encodeURIComponent(ioFilter)}`),
      fetchJson<{ scatter: typeof scatterPts; tcp_graph: typeof tcpPts }>(`/api/suite/plots?session_id=${activeSid}`),
      fetchJson<{ checksums: { good: number; bad: number; unverified: number } }>(`/api/suite/checksums?session_id=${activeSid}`),
    ]);
    setIoPoints(io.points);
    setScatterPts(pl.scatter);
    setTcpPts(pl.tcp_graph);
    setChecksums(cs.checksums);
  };

  const TABS: Array<{ id: WTab; label: string; icon: React.ReactNode }> = [
    { id: 'tools', label: 'CLI Utilities & Files', icon: <Terminal className="h-3.5 w-3.5" /> },
    { id: 'graphs', label: 'I/O, SMA/EWMA & Plots', icon: <Activity className="h-3.5 w-3.5" /> },
    { id: 'telecom', label: 'VoIP / Telecom / Stats', icon: <Globe className="h-3.5 w-3.5" /> },
    { id: 'keys', label: 'Decryption & Macros', icon: <KeyRound className="h-3.5 w-3.5" /> },
    { id: 'profiles', label: 'Profiles & UAT', icon: <Settings className="h-3.5 w-3.5" /> },
    { id: 'coloring', label: 'JSONC Coloring', icon: <Palette className="h-3.5 w-3.5" /> },
    { id: 'lua', label: 'Lua Plugins', icon: <Code2 className="h-3.5 w-3.5" /> },
    { id: 'theme', label: 'Accessibility & Theme', icon: <Settings className="h-3.5 w-3.5" /> },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-2.5 text-xs">
        <div className="flex items-center gap-2">
          <span className="text-slate-400">Active Capture:</span>
          <select
            value={activeSid ?? ''}
            onChange={(e) => {
              const id = e.target.value ? Number(e.target.value) : null;
              setActiveSid(id);
              onSessionChange(id);
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            {sessions.length === 0 && <option value="">No captures yet</option>}
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>#{s.id} {s.name}</option>
            ))}
          </select>
        </div>
        {activeSid && (
          <div className="flex flex-wrap gap-1.5">
            {(['pdml', 'psml', 'json', 'csv', 'ps', 'text'] as const).map((fmt) => (
              <a
                key={fmt}
                href={`/api/suite/export-packets?format=${fmt}&session_id=${activeSid}`}
                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-[10px] uppercase text-cyan-200 hover:border-cyan-500"
              >
                <Download className="h-3 w-3" /> {fmt}
              </a>
            ))}
          </div>
        )}
      </div>

      {msg && (
        <div className="rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-100">{msg}</div>
      )}

      <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-2">
        {TABS.map((t) => (
          <button
            key={t.id}
            onClick={() => { setTab(t.id); setMsg(null); }}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              tab === t.id ? 'border border-cyan-500/40 bg-cyan-500/15 text-cyan-200' : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
            }`}
          >
            {t.icon} {t.label}
          </button>
        ))}
      </div>

      {/* TAB 1: CLI Utilities, Processes, File Ops & GeoIP */}
      {tab === 'tools' && (
        <div className="space-y-4">
          <Panel
            title={`Wireshark Companion Utilities (${cliInv?.available_count ?? 0}/${cliInv?.total_count ?? 11} Available)`}
            subtitle="Direct, sandbox-safe wrappers around installed Wireshark CLI binaries"
          >
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {(cliInv?.utilities || []).map((u) => (
                <div key={u.name} className={`rounded-lg border p-2.5 text-xs ${u.available ? 'border-emerald-500/30 bg-emerald-500/8' : 'border-slate-800 bg-slate-950/60'}`}>
                  <div className="flex items-center justify-between font-mono font-semibold">
                    <span className="text-slate-100">{u.name}</span>
                    <span className={u.available ? 'text-emerald-400' : 'text-slate-500'}>{u.available ? 'OK' : 'MISSING'}</span>
                  </div>
                  <div className="mt-1 truncate text-[10px] text-slate-400">{u.version || u.path || 'Not installed'}</div>
                </div>
              ))}
            </div>
          </Panel>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <Panel title="capinfos / captype & editcap / reordercap" subtitle="Inspect metadata, strip process metadata, time-shift, slice, dedup, or compress">
              <div className="flex flex-wrap gap-2">
                <button
                  disabled={!activeSid}
                  onClick={async () => {
                    if (!activeSid) return;
                    const r = await fetchJson<{ raw: string; captype: string }>(`/api/suite/capinfos/${activeSid}`);
                    setCapinfosText(`captype: ${r.captype}\n\n${r.raw}`);
                  }}
                  className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-40"
                >
                  Run capinfos
                </button>
                <button
                  disabled={!activeSid}
                  onClick={async () => {
                    if (!activeSid) return;
                    const r = await fetchJson<{ session_id: number; file_name: string }>(`/api/suite/reordercap/${activeSid}`, { method: 'POST' });
                    setMsg(`Reordered capture → Session #${r.session_id} (${r.file_name})`);
                    onRefresh();
                  }}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700 disabled:opacity-40"
                >
                  reordercap
                </button>
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                <select value={editOp} onChange={(e) => setEditOp(e.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200">
                  <option value="strip_metadata">Strip Metadata (share-safe pcap)</option>
                  <option value="dedup">Deduplicate packets (-D)</option>
                  <option value="time_shift">Time Shift seconds (-t)</option>
                  <option value="slice">Slice Frame Range (e.g. 1-50)</option>
                  <option value="compress_gz">Compress gzip (.pcapng.gz)</option>
                </select>
                <input value={editParam} onChange={(e) => setEditParam(e.target.value)} placeholder="Optional param" className="w-36 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200" />
                <button
                  disabled={!activeSid}
                  onClick={async () => {
                    if (!activeSid) return;
                    if (editOp === 'compress_gz') {
                      const res = await fetch('/api/suite/editcap', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ session_id: activeSid, operation: editOp, param: editParam }) });
                      const blob = await res.blob();
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a'); a.href = url; a.download = `capture_${activeSid}.pcapng.gz`; a.click(); URL.revokeObjectURL(url);
                      setMsg('Downloaded gzip-compressed capture.');
                      return;
                    }
                    const r = await fetchJson<{ session_id: number; file_name: string }>('/api/suite/editcap', { method: 'POST', body: JSON.stringify({ session_id: activeSid, operation: editOp, param: editParam }) });
                    setMsg(`editcap (${editOp}) → Session #${r.session_id} (${r.file_name})`);
                    onRefresh();
                  }}
                  className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-40"
                >
                  Run editcap
                </button>
              </div>
              {capinfosText && <pre data-lenis-prevent className="mt-3 max-h-48 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-cyan-200">{capinfosText}</pre>}
            </Panel>

            <Panel title="text2pcap — Import ASCII Hex Dump" subtitle="Convert raw hex dump text directly into a parsed .pcapng session">
              <textarea
                data-lenis-prevent
                rows={5}
                value={hexDump}
                onChange={(e) => setHexDump(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] text-slate-200"
              />
              <button
                onClick={async () => {
                  try {
                    const r = await fetchJson<{ session_id: number; file_name: string }>('/api/suite/text2pcap', { method: 'POST', body: JSON.stringify({ name: 'Hex Dump Import', hex_dump: hexDump, dummy_proto: 'eth' }) });
                    setMsg(`Imported via text2pcap → Session #${r.session_id} (${r.file_name})`);
                    onRefresh();
                  } catch (e) { setMsg(e instanceof Error ? e.message : 'text2pcap failed'); }
                }}
                className="mt-2 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
              >
                Import Hex Dump
              </button>
            </Panel>

            <Panel title="mergecap — Merge Multiple Captures" subtitle="Select 2 or more sessions to merge chronologically">
              <div className="mb-2 flex flex-wrap gap-2">
                {sessions.map((s) => {
                  const checked = mergeIds.includes(s.id);
                  return (
                    <button
                      key={s.id}
                      onClick={() => setMergeIds((prev) => checked ? prev.filter((id) => id !== s.id) : [...prev, s.id])}
                      className={`rounded border px-2 py-1 text-xs ${checked ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200' : 'border-slate-700 text-slate-400'}`}
                    >
                      #{s.id} {s.name.slice(0, 22)}
                    </button>
                  );
                })}
              </div>
              <button
                disabled={mergeIds.length < 2}
                onClick={async () => {
                  const r = await fetchJson<{ session_id: number; file_name: string }>('/api/suite/mergecap', { method: 'POST', body: JSON.stringify({ session_ids: mergeIds }) });
                  setMsg(`Merged ${mergeIds.length} captures → Session #${r.session_id} (${r.file_name})`);
                  setMergeIds([]);
                  onRefresh();
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-violet-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-violet-400 disabled:opacity-40"
              >
                <GitMerge className="h-3.5 w-3.5" /> Merge Selected
              </button>
            </Panel>

            <Panel title="mmdbresolve — MaxMind IP Geolocation" subtitle={cliInv?.geoip_ready ? 'MaxMind .mmdb database detected' : 'Configure GeoLite2 .mmdb in data/config/geoip/'}>
              <div className="flex gap-2">
                <input value={geoInput} onChange={(e) => setGeoInput(e.target.value)} className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200" />
                <button
                  onClick={async () => {
                    const r = await fetchJson<{ raw_output?: string; message?: string }>('/api/suite/geoip', { method: 'POST', body: JSON.stringify({ ips: geoInput.split(',').map((s) => s.trim()) }) });
                    setGeoOutput(r.raw_output || r.message || 'Done');
                  }}
                  className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
                >
                  Resolve
                </button>
              </div>
              {geoOutput && <pre className="mt-2 whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-300">{geoOutput}</pre>}
            </Panel>
          </div>

          <Panel title="Host Process Attribution (Local Sockets → PID)" subtitle="Passive socket table via ss -tunp correlating traffic with local processes">
            <div data-lenis-prevent className="max-h-56 overflow-auto">
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="sticky top-0 bg-slate-950 text-slate-400"><tr><th className="py-1.5 pr-2">Proto</th><th className="py-1.5 pr-2">State</th><th className="py-1.5 pr-2">Local</th><th className="py-1.5 pr-2">Peer</th><th className="py-1.5">Process / PID</th></tr></thead>
                <tbody className="divide-y divide-slate-800/60">
                  {processes.slice(0, 40).map((p, i) => (
                    <tr key={i}><td className="py-1 pr-2 text-cyan-300">{p.protocol}</td><td className="py-1 pr-2 text-slate-400">{p.state}</td><td className="py-1 pr-2">{p.local}</td><td className="py-1 pr-2">{p.peer}</td><td className="py-1 text-emerald-300">{p.process} {p.pid ? `(${p.pid})` : ''}</td></tr>
                  ))}
                  {processes.length === 0 && <tr><td colSpan={5} className="py-4 text-center font-sans text-slate-500">No active sockets exposed in this namespace.</td></tr>}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 2: I/O Graphs (Histogram, SMA, EWMA) + Scatter + TCP Stream Graph */}
      {tab === 'graphs' && (
        <div className="space-y-4">
          {checksums && (
            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/10 p-3 text-xs"><span className="text-slate-400">Checksums Good</span><div className="font-mono text-xl font-semibold text-emerald-300">{checksums.good}</div></div>
              <div className="rounded-xl border border-rose-500/25 bg-rose-500/10 p-3 text-xs"><span className="text-slate-400">Checksums Bad</span><div className="font-mono text-xl font-semibold text-rose-300">{checksums.bad}</div></div>
              <div className="rounded-xl border border-slate-700 bg-slate-900/70 p-3 text-xs"><span className="text-slate-400">Unverified</span><div className="font-mono text-xl font-semibold text-slate-300">{checksums.unverified}</div></div>
            </div>
          )}

          <Panel
            title="I/O Graph — Histogram + SMA + EWMA"
            subtitle="Powered by tshark -z io,stat with Simple & Exponential Moving Averages"
            action={
              <div className="flex flex-wrap items-center gap-2">
                <input value={ioFilter} onChange={(e) => setIoFilter(e.target.value)} placeholder="Filter (optional)" className="w-40 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-200" />
                <select value={ioInterval} onChange={(e) => setIoInterval(Number(e.target.value))} className="rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-200">
                  <option value={0.5}>0.5s</option><option value={1}>1s</option><option value={2}>2s</option><option value={5}>5s</option>
                </select>
                <button onClick={loadGraphs} className="inline-flex items-center gap-1 rounded bg-cyan-500 px-2.5 py-1 text-xs font-semibold text-slate-950"><RefreshCw className="h-3 w-3" /> Update</button>
              </div>
            }
          >
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={ioPoints}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 10 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 10 }} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                  <Bar dataKey="frames" name="Frames (Histogram)" fill="#0891b2" fillOpacity={0.55} />
                  <Line type="monotone" dataKey="sma" name="SMA" stroke="#fbbf24" strokeWidth={2} dot={false} />
                  <Line type="monotone" dataKey="ewma" name="EWMA" stroke="#f43f5e" strokeWidth={2} dot={false} />
                </ComposedChart>
              </ResponsiveContainer>
            </div>
          </Panel>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <Panel title="Plots — Packet Length Scatter Plot" subtitle="Frame length (bytes) over relative time">
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ScatterChart>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis type="number" dataKey="time" name="Time (s)" stroke="#64748b" tick={{ fontSize: 10 }} />
                    <YAxis type="number" dataKey="length" name="Bytes" stroke="#64748b" tick={{ fontSize: 10 }} />
                    <Tooltip cursor={{ strokeDasharray: '3 3' }} contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                    <Scatter name="Packets" data={scatterPts} fill="#34d399" />
                  </ScatterChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            <Panel title="TCP Stream Graph (Sequence & Window)" subtitle="Relative time vs TCP Window Size">
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ComposedChart data={tcpPts.slice(0, 150)}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 10 }} />
                    <YAxis stroke="#64748b" tick={{ fontSize: 10 }} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }} />
                    <Line type="monotone" dataKey="window" name="Window Size" stroke="#a78bfa" strokeWidth={2} dot={false} />
                    <Line type="monotone" dataKey="rtt_ms" name="ACK RTT (ms)" stroke="#22d3ee" strokeWidth={1.5} dot={false} />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 3: VoIP / Telecom / Cellular / BT / WLAN / Enterprise Stats */}
      {tab === 'telecom' && (
        <div className="space-y-4">
          <Panel title="Statistical & Telecom Modules (TShark -z Taps)" subtitle="DHCP, SMB2 SRT, F5, SIP, RTP Streams, GSM, ISUP, 3GPP Uu RLC, WLAN & Bluetooth">
            <div className="mb-3 flex flex-wrap gap-1.5">
              {statCatalog.map((m) => (
                <button
                  key={m.key}
                  onClick={() => setStatKey(m.key)}
                  className={`rounded-lg border px-2.5 py-1 text-[11px] transition ${
                    statKey === m.key ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200' : 'border-slate-700 bg-slate-950 text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
            <pre data-lenis-prevent className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-200">
              {statOutput || 'Select a capture session to inspect module output.'}
            </pre>
          </Panel>

          <Panel title="Export Embedded Objects (tshark --export-objects)" subtitle="Detect transferable files inside HTTP, SMB, TFTP, IMF, or DICOM streams">
            <div className="flex flex-wrap items-center gap-2">
              <select value={objProto} onChange={(e) => setObjProto(e.target.value)} className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200">
                {['http', 'smb', 'tftp', 'imf', 'dicom'].map((p) => <option key={p} value={p}>{p.toUpperCase()}</option>)}
              </select>
              <button
                disabled={!activeSid}
                onClick={async () => {
                  if (!activeSid) return;
                  const r = await fetchJson<{ count: number; objects: Array<{ name: string; size_bytes: number }> }>(`/api/suite/export-objects?protocol=${objProto}&session_id=${activeSid}`);
                  setObjResult(JSON.stringify(r, null, 2));
                }}
                className="rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 disabled:opacity-40"
              >
                Scan Objects
              </button>
            </div>
            {objResult && <pre className="mt-2 rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-emerald-200">{objResult}</pre>}
          </Panel>
        </div>
      )}

      {/* TAB 4: Decryption Keys + Saved Filters & Macros */}
      {tab === 'keys' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <Panel title="Decryption Key Manager" subtitle="TLS keylog, IEEE 802.11 WEP/WPA/WPA2, IPsec/ISAKMP, Kerberos, SNMPv3">
            <div className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
              <select value={newKey.protocol} onChange={(e) => setNewKey({ ...newKey, protocol: e.target.value })} className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200">
                {['tls', 'wlan', 'ipsec', 'isakmp', 'kerberos', 'snmpv3'].map((p) => <option key={p} value={p}>{p.toUpperCase()}</option>)}
              </select>
              <input value={newKey.key_type} onChange={(e) => setNewKey({ ...newKey, key_type: e.target.value })} placeholder="Type (keylog_file / wpa-pwd)" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200" />
              <input value={newKey.name} onChange={(e) => setNewKey({ ...newKey, name: e.target.value })} placeholder="Label" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200" />
              <input type="password" value={newKey.key_value} onChange={(e) => setNewKey({ ...newKey, key_value: e.target.value })} placeholder="Key / passphrase / path" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200" />
            </div>
            <button
              onClick={async () => {
                await fetchJson('/api/suite/decryption-keys', { method: 'POST', body: JSON.stringify(newKey) });
                setNewKey({ ...newKey, name: '', key_value: '' });
                const r = await fetchJson<{ items: typeof keys }>('/api/suite/decryption-keys');
                setKeys(r.items);
              }}
              className="mb-3 inline-flex items-center gap-1 rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
            >
              <Plus className="h-3.5 w-3.5" /> Add Key
            </button>
            <div className="space-y-1.5">
              {keys.map((k) => (
                <div key={k.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-2.5 py-2 text-xs">
                  <div><span className="rounded bg-violet-500/20 px-1.5 py-0.5 font-mono text-[10px] uppercase text-violet-300">{k.protocol}</span> <strong className="ml-1 text-slate-200">{k.name}</strong> <span className="ml-1 font-mono text-slate-500">{k.key_value_masked}</span></div>
                  <button onClick={async () => { await fetchJson(`/api/suite/decryption-keys/${k.id}`, { method: 'DELETE' }); setKeys((prev) => prev.filter((x) => x.id !== k.id)); }} className="text-slate-400 hover:text-rose-300"><Trash2 className="h-3.5 w-3.5" /></button>
                </div>
              ))}
            </div>
          </Panel>

          <Panel title="Saved Display Filters & Macros" subtitle="Reusable filter expressions persisted in SQLite">
            <div className="mb-3 space-y-2">
              <div className="flex gap-2">
                <input value={newFilter.name} onChange={(e) => setNewFilter({ ...newFilter, name: e.target.value })} placeholder="Name (e.g. syn_scan)" className="flex-1 rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200" />
                <label className="flex items-center gap-1 text-xs text-slate-300"><input type="checkbox" checked={newFilter.is_macro} onChange={(e) => setNewFilter({ ...newFilter, is_macro: e.target.checked })} /> Macro</label>
              </div>
              <input value={newFilter.expression} onChange={(e) => setNewFilter({ ...newFilter, expression: e.target.value })} placeholder="tcp.flags.syn == 1 && tcp.flags.ack == 0" className="w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200" />
              <button
                onClick={async () => {
                  await fetchJson('/api/suite/filters', { method: 'POST', body: JSON.stringify(newFilter) });
                  setNewFilter({ name: '', expression: '', is_macro: false });
                  const r = await fetchJson<{ items: typeof filters }>('/api/suite/filters');
                  setFilters(r.items);
                }}
                className="inline-flex items-center gap-1 rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
              >
                <Save className="h-3.5 w-3.5" /> Save Filter
              </button>
            </div>
            <div className="space-y-1.5">
              {filters.map((f) => (
                <div key={f.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-2.5 py-2 text-xs">
                  <div className="min-w-0 pr-2"><div className="font-semibold text-slate-200">{f.name} {f.is_macro && <span className="rounded bg-amber-500/20 px-1 text-[10px] text-amber-300">macro</span>}</div><div className="truncate font-mono text-[11px] text-cyan-300">{f.expression}</div></div>
                  <button onClick={async () => { await fetchJson(`/api/suite/filters/${f.id}`, { method: 'DELETE' }); setFilters((prev) => prev.filter((x) => x.id !== f.id)); }} className="text-slate-400 hover:text-rose-300"><Trash2 className="h-3.5 w-3.5" /></button>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 5: Configuration Profiles & UAT */}
      {tab === 'profiles' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <Panel title="Configuration Profiles" subtitle="Parent profile inheritance & auto-switch rules">
            <div className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input value={newProfile.name} onChange={(e) => setNewProfile({ ...newProfile, name: e.target.value })} placeholder="Profile name" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200" />
              <input value={newProfile.parent_name} onChange={(e) => setNewProfile({ ...newProfile, parent_name: e.target.value })} placeholder="Parent (optional)" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200" />
              <input value={newProfile.auto_switch_rule} onChange={(e) => setNewProfile({ ...newProfile, auto_switch_rule: e.target.value })} placeholder="Auto-switch rule" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200" />
            </div>
            <button onClick={async () => { await fetchJson('/api/suite/profiles', { method: 'POST', body: JSON.stringify(newProfile) }); setNewProfile({ name: '', parent_name: '', auto_switch_rule: '' }); const r = await fetchJson<{ items: typeof profiles }>('/api/suite/profiles'); setProfiles(r.items); }} className="mb-3 rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950">Create Profile</button>
            <div className="space-y-1.5">
              {profiles.map((p) => (
                <div key={p.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
                  <div><strong className="text-slate-100">{p.name}</strong> {p.parent_name && <span className="text-slate-500">← {p.parent_name}</span>}</div>
                  <button onClick={async () => { await fetchJson(`/api/suite/profiles/${p.id}/activate`, { method: 'POST' }); const r = await fetchJson<{ items: typeof profiles }>('/api/suite/profiles'); setProfiles(r.items); }} className={`rounded px-2 py-0.5 text-[11px] ${p.is_active ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-300'}`}>{p.is_active ? 'Active' : 'Activate'}</button>
                </div>
              ))}
            </div>
          </Panel>

          <Panel title="User Accessible Tables (UAT)" subtitle="Structured Decode-As & custom dissector mappings">
            <div className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input value={newUat.table_name} onChange={(e) => setNewUat({ ...newUat, table_name: e.target.value })} placeholder="Table name" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200" />
              <input value={newUat.key} onChange={(e) => setNewUat({ ...newUat, key: e.target.value })} placeholder="Key (e.g. tcp.port==8443)" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200" />
              <input value={newUat.value} onChange={(e) => setNewUat({ ...newUat, value: e.target.value })} placeholder="Value (e.g. tls)" className="rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-xs text-slate-200" />
            </div>
            <button onClick={async () => { await fetchJson('/api/suite/uat', { method: 'POST', body: JSON.stringify(newUat) }); setNewUat({ ...newUat, key: '', value: '' }); const r = await fetchJson<{ items: typeof uats }>('/api/suite/uat'); setUats(r.items); }} className="mb-3 rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950">Add UAT Entry</button>
            <div className="space-y-1.5">
              {uats.map((u) => (
                <div key={u.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950/60 px-3 py-2 font-mono text-[11px]">
                  <span><span className="text-cyan-300">{u.table_name}</span>: {u.key} → <span className="text-emerald-300">{u.value}</span></span>
                  <button onClick={async () => { await fetchJson(`/api/suite/uat/${u.id}`, { method: 'DELETE' }); setUats((prev) => prev.filter((x) => x.id !== u.id)); }} className="text-slate-400 hover:text-rose-300"><Trash2 className="h-3.5 w-3.5" /></button>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 6: JSONC Coloring Rules */}
      {tab === 'coloring' && (
        <Panel
          title="Rule-Based Packet Coloring (JSONC)"
          subtitle="Stored at data/config/coloring_rules.jsonc with comments supported"
          action={
            <button
              onClick={async () => {
                try {
                  await fetchJson('/api/suite/coloring-rules', { method: 'PUT', body: JSON.stringify({ content: coloringJsonc }) });
                  setMsg('Coloring rules JSONC saved.');
                } catch (e) { setMsg(e instanceof Error ? e.message : 'Invalid JSONC'); }
              }}
              className="inline-flex items-center gap-1 rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
            >
              <Save className="h-3.5 w-3.5" /> Save JSONC
            </button>
          }
        >
          <textarea data-lenis-prevent rows={16} value={coloringJsonc} onChange={(e) => setColoringJsonc(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-cyan-100" />
        </Panel>
      )}

      {/* TAB 7: Lua Plugin & Script Runner */}
      {tab === 'lua' && (
        <Panel title="Lua Dissector / Plugin Manager" subtitle="Execute custom Lua scripts via `tshark -X lua_script:<file>` (desktop breakpoint debugging requires a Lua DAP)">
          <div className="mb-2 flex gap-2">
            <input value={luaName} onChange={(e) => setLuaName(e.target.value)} placeholder="Script name" className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200" />
            <button
              onClick={async () => {
                const r = await fetchJson<{ id: number; name: string }>('/api/suite/lua', { method: 'POST', body: JSON.stringify({ name: luaName, description: 'Custom TShark Lua script', code: luaCode }) });
                setMsg(`Saved Lua script "${r.name}"`);
                const list = await fetchJson<{ items: typeof luaScripts }>('/api/suite/lua');
                setLuaScripts(list.items);
              }}
              className="inline-flex items-center gap-1 rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950"
            >
              <FileCode className="h-3.5 w-3.5" /> Save Script
            </button>
          </div>
          <textarea data-lenis-prevent rows={10} value={luaCode} onChange={(e) => setLuaCode(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-emerald-200" />
          <div className="mt-3 flex flex-wrap gap-2">
            {luaScripts.map((s) => (
              <button
                key={s.id}
                disabled={!activeSid}
                onClick={async () => {
                  if (!activeSid) return;
                  const r = await fetchJson<{ stdout: string; stderr: string; returncode: number }>(`/api/suite/lua/${s.id}/run?session_id=${activeSid}`, { method: 'POST' });
                  setLuaOutput(`exit=${r.returncode}\n${r.stdout}\n${r.stderr}`);
                }}
                className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-1 text-xs text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-40"
              >
                <Play className="h-3 w-3" /> Run {s.name}
              </button>
            ))}
          </div>
          {luaOutput && <pre data-lenis-prevent className="mt-3 max-h-48 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">{luaOutput}</pre>}
        </Panel>
      )}

      {/* TAB 8: Theme Engine & Accessibility */}
      {tab === 'theme' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <Panel title="Theme & Accessibility Engine" subtitle="Light, Dark, System, High Contrast, Color-Blind Safe & Icon Zoom">
            <div className="space-y-4 text-xs">
              <div>
                <div className="mb-1.5 text-slate-400">Theme Mode</div>
                <div className="flex flex-wrap gap-2">
                  {['dark', 'light', 'high-contrast'].map((m) => (
                    <button key={m} onClick={() => onThemeChange({ mode: m })} className={`rounded-lg border px-3 py-1.5 capitalize ${themeMode === m ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200' : 'border-slate-700 text-slate-300'}`}>{m}</button>
                  ))}
                </div>
              </div>
              <label className="flex items-center gap-2 text-slate-200">
                <input type="checkbox" checked={colorblind} onChange={(e) => onThemeChange({ colorblind: e.target.checked })} className="accent-cyan-500" />
                Color-Blind Safe Palette (Okabe-Ito hue shifts & shape indicators)
              </label>
              <div>
                <div className="mb-1 flex justify-between text-slate-400"><span>Contrast Level</span><span className="font-mono">{contrast.toFixed(2)}</span></div>
                <input type="range" min={0.9} max={1.35} step={0.05} value={contrast} onChange={(e) => onThemeChange({ contrast: Number(e.target.value) })} className="w-full accent-cyan-500" />
              </div>
              <div>
                <div className="mb-1 flex justify-between text-slate-400"><span>UI Zoom / Icon Scale</span><span className="font-mono">{iconScale.toFixed(2)}x</span></div>
                <input type="range" min={0.85} max={1.2} step={0.05} value={iconScale} onChange={(e) => onThemeChange({ iconScale: Number(e.target.value) })} className="w-full accent-cyan-500" />
              </div>
            </div>
          </Panel>

          <Panel
            title="Custom JSONC Theme File"
            subtitle="Stored at data/config/theme.jsonc"
            action={<button onClick={async () => { await fetchJson('/api/suite/theme', { method: 'PUT', body: JSON.stringify({ content: themeJsonc }) }); setMsg('Theme JSONC saved.'); }} className="rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950">Save</button>}
          >
            <textarea rows={10} value={themeJsonc} onChange={(e) => setThemeJsonc(e.target.value)} className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-cyan-100" />
          </Panel>
        </div>
      )}
    </div>
  );
};
