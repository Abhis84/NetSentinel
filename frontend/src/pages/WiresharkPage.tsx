import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bookmark,
  ChevronDown,
  ChevronRight,
  Download,
  Filter,
  Globe,
  Layers,
  MessageSquare,
  Network,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { formatBytes, Panel } from '../components/ui';
import { maskSensitiveText } from '../components/DecryptionHelperModal';

type SubTab = 'packets' | 'expert' | 'conversations' | 'hierarchy' | 'objects' | 'bookmarks';

const COLOR_RULE_CLASSES: Record<string, string> = {
  bad_tcp: 'bg-rose-500/18 text-rose-100 border-l-2 border-l-rose-500',
  syn: 'bg-amber-500/12 text-amber-100 border-l-2 border-l-amber-400',
  http: 'bg-emerald-500/10 text-emerald-100 border-l-2 border-l-emerald-400',
  tls: 'bg-violet-500/10 text-violet-100 border-l-2 border-l-violet-400',
  dns: 'bg-sky-500/10 text-sky-100 border-l-2 border-l-sky-400',
  icmp: 'bg-yellow-500/10 text-yellow-100 border-l-2 border-l-yellow-400',
  arp: 'bg-slate-700/30 text-slate-200 border-l-2 border-l-slate-400',
  udp: 'bg-indigo-500/8 text-slate-200 border-l-2 border-l-indigo-400/70',
  tcp: 'bg-slate-900/40 text-slate-200 border-l-2 border-l-cyan-500/40',
  default: 'text-slate-300 border-l-2 border-l-transparent',
};

const QUICK_FILTERS = [
  { label: 'SYN Only', expr: 'tcp.flags.syn == 1 && tcp.flags.ack == 0' },
  { label: 'RST / Errors', expr: 'tcp.flags.reset == 1' },
  { label: 'DNS', expr: 'dns' },
  { label: 'NXDOMAIN', expr: 'dns.flags.rcode == 3' },
  { label: 'HTTP Requests', expr: 'http.request' },
  { label: 'TLS', expr: 'tls' },
  { label: 'ICMP', expr: 'icmp' },
  { label: 'ARP', expr: 'arp' },
];

interface Props {
  selectedSessionId: number | null;
  onSessionChange: (id: number | null) => void;
  maskSensitive?: boolean;
  onToggleMask?: () => void;
  initialFilter?: string;
  onClearInitialFilter?: () => void;
}

export const WiresharkPage: React.FC<Props> = ({
  selectedSessionId,
  onSessionChange,
  maskSensitive = true,
  onToggleMask,
  initialFilter = '',
  onClearInitialFilter,
}) => {
  const [sessions, setSessions] = useState<Array<{ id: number; name: string; source_type: string; size_bytes: number; packet_count: number }>>([]);
  const [activeSid, setActiveSid] = useState<number | null>(selectedSessionId);
  const [tab, setTab] = useState<SubTab>('packets');
  const [displayFilter, setDisplayFilter] = useState('');
  const [appliedFilter, setAppliedFilter] = useState('');
  const [filterError, setFilterError] = useState<string | null>(null);
  const [packets, setPackets] = useState<Array<{
    frame_number: number; time_relative: number; src: string; dst: string;
    src_port: number | null; dst_port: number | null; tcp_flags: string | null;
    tcp_stream: number | null; udp_stream: number | null; protocol: string;
    length: number; info: string; color_rule: string;
  }>>([]);
  const [totalPackets, setTotalPackets] = useState(0);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);
  const [frameData, setFrameData] = useState<{
    layers: Array<{
      name: string;
      byte_offset?: number | null;
      byte_length?: number | null;
      fields: Array<{ text: string; depth: number; byte_offset?: number | null; byte_length?: number | null }>;
    }>;
    hex_lines: Array<{ offset: string; hex: string; ascii: string }>;
  } | null>(null);
  const [highlightRange, setHighlightRange] = useState<[number, number] | null>(null);
  const [checkState, setCheckState] = useState<{ valid: boolean; error: string | null } | null>(null);
  const [suggestions, setSuggestions] = useState<Array<{ f: string; n?: string }>>([]);
  const [expandedLayers, setExpandedLayers] = useState<Record<number, boolean>>({ 0: true, 1: true, 2: true, 3: true });

  // Stream modal
  const [streamOpen, setStreamOpen] = useState(false);
  const [bytesMode, setBytesMode] = useState<'ascii' | 'utf8'>('ascii');
  const [diagram, setDiagram] = useState<Array<{ layer: string; fields: Array<{ name: string; value: string }> }>>([]);
  const [findQuery, setFindQuery] = useState('');
  const [findType, setFindType] = useState<'string' | 'hex' | 'display_filter' | 'frame'>('string');
  const [findMsg, setFindMsg] = useState<string | null>(null);
  const [copyMsg, setCopyMsg] = useState<string | null>(null);
  const [streamProto, setStreamProto] = useState<'tcp' | 'udp' | 'http' | 'tls'>('tcp');
  const [streamId, setStreamId] = useState(0);
  const [streamMode, setStreamMode] = useState<'ascii' | 'hex'>('ascii');
  const [streamData, setStreamData] = useState<{
    filter: string; node0: string; node1: string;
    chunks: Array<{ direction: 'client' | 'server'; bytes: number; content: string }>;
  } | null>(null);

  // Secondary tabs state
  const [expert, setExpert] = useState<{
    counts: Record<string, number>;
    sections: Record<string, Array<{ frequency: number; group: string; protocol: string; summary: string }>>;
  } | null>(null);
  const [convProto, setConvProto] = useState<'tcp' | 'udp' | 'ip' | 'ipv6'>('tcp');
  const [convView, setConvView] = useState<'conversations' | 'endpoints'>('conversations');
  const [convs, setConvs] = useState<Array<{
    src: string; dst: string; frames_in: number; bytes_in: number; frames_out: number;
    bytes_out: number; total_frames: number; total_bytes: number; duration: number;
  }>>([]);
  const [endpoints, setEndpoints] = useState<Array<{
    address: string; packets: number; bytes: number; tx_packets: number; tx_bytes: number; rx_packets: number; rx_bytes: number;
  }>>([]);
  const [hierarchy, setHierarchy] = useState<Array<{ protocol: string; depth: number; frames: number; bytes: number; pct: number }>>([]);
  const [objects, setObjects] = useState<{
    http_requests: Array<{ frame_number: number; src_ip: string; host: string; method: string; uri: string; user_agent: string }>;
    tls_sni: Array<{ server_name: string; count: number }>;
    dns_queries: Array<{ frame_number: number; src_ip: string; query: string; qtype: string; rcode: number | null }>;
  } | null>(null);
  const [bookmarks, setBookmarks] = useState<Array<{ id: number; frame_number: number; label: string; comment: string; color: string }>>([]);
  const [bmComment, setBmComment] = useState('');
  const [bmLabel, setBmLabel] = useState('Suspicious');

  const loadSessions = async () => {
    try {
      const res = await api.wsSessions();
      setSessions(res.items);
      if (selectedSessionId && res.items.some((s) => s.id === selectedSessionId)) {
        setActiveSid(selectedSessionId);
      } else if (!activeSid && res.items.length > 0) {
        setActiveSid(res.items[0].id);
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadSessions();
  }, [selectedSessionId]);

  useEffect(() => {
    if (initialFilter) {
      setDisplayFilter(initialFilter);
      setAppliedFilter(initialFilter);
      setTab('packets');
      onClearInitialFilter?.();
    }
  }, [initialFilter]);

  const loadPackets = async (sid: number | null, flt: string) => {
    if (!sid) return;
    setFilterError(null);
    try {
      const res = await api.wsPackets({ session_id: sid, filter: flt, limit: 250 });
      if (res.error) setFilterError(res.error);
      setPackets(res.items);
      setTotalPackets(res.total);
      if (res.items.length > 0 && !selectedFrame) {
        inspectFrame(sid, res.items[0].frame_number);
      }
    } catch (e) {
      setFilterError(e instanceof Error ? e.message : 'Failed to load packets');
    }
  };

  // Debounced live display filter syntax check + field autocomplete via sharkd
  useEffect(() => {
    if (!activeSid || !displayFilter.trim()) {
      setCheckState(null);
      setSuggestions([]);
      return;
    }
    const t = window.setTimeout(() => {
      fetch(`/api/wireshark/check?session_id=${activeSid}&filter=${encodeURIComponent(displayFilter)}`)
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => d && setCheckState(d))
        .catch(() => {});
      const token = displayFilter.trim().split(/[\s&|!()=<>]+/).pop() || '';
      if (token.length >= 2 && /^[a-z0-9_.]+$/i.test(token)) {
        fetch(`/api/wireshark/complete?session_id=${activeSid}&field=${encodeURIComponent(token)}`)
          .then((r) => (r.ok ? r.json() : null))
          .then((d) => setSuggestions(d?.items?.slice(0, 8) || []))
          .catch(() => {});
      } else {
        setSuggestions([]);
      }
    }, 220);
    return () => window.clearTimeout(t);
  }, [displayFilter, activeSid]);

  const inspectFrame = async (sid: number, frameNumber: number) => {
    setSelectedFrame(frameNumber);
    setFrameData(null);
    setHighlightRange(null);
    setDiagram([]);
    try {
      const [res, diag] = await Promise.all([
        api.wsFrame(frameNumber, sid),
        fetch(`/api/suite/diagram/${frameNumber}?session_id=${sid}`).then((r) => (r.ok ? r.json() : { diagram: [] })),
      ]);
      setFrameData({ layers: res.layers, hex_lines: res.hex_lines });
      setDiagram(diag.diagram || []);
    } catch {
      setFrameData(null);
    }
  };

  // Keyboard navigation across packet list (ArrowUp / ArrowDown / j / k)
  useEffect(() => {
    if (tab !== 'packets' || !activeSid || packets.length === 0) return;
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      const curIdx = packets.findIndex((p) => p.frame_number === selectedFrame);
      if (e.key === 'ArrowDown' || e.key === 'j') {
        e.preventDefault();
        const next = packets[Math.min(packets.length - 1, Math.max(0, curIdx + 1))];
        if (next) inspectFrame(activeSid, next.frame_number);
      } else if (e.key === 'ArrowUp' || e.key === 'k') {
        e.preventDefault();
        const prev = packets[Math.max(0, curIdx - 1)];
        if (prev) inspectFrame(activeSid, prev.frame_number);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [tab, activeSid, packets, selectedFrame]);

  const handleFind = async () => {
    if (!activeSid || !findQuery.trim()) return;
    setFindMsg(null);
    const res = await fetch(
      `/api/suite/find?session_id=${activeSid}&search_type=${findType}&q=${encodeURIComponent(findQuery)}`
    ).then((r) => r.json());
    if (res.error) {
      setFindMsg(res.error);
    } else if (res.frames?.length > 0) {
      setFindMsg(`Found ${res.count} match(es) — jumped to #${res.frames[0]}`);
      inspectFrame(activeSid, res.frames[0]);
    } else {
      setFindMsg('No matching frames found.');
    }
  };

  const handleCopyAsHtml = async () => {
    const rows = packets
      .slice(0, 100)
      .map(
        (p) =>
          `<tr><td>${p.frame_number}</td><td>${p.time_relative.toFixed(4)}</td><td>${p.src}</td><td>${p.dst}</td><td>${p.protocol}</td><td>${p.length}</td><td>${p.info}</td></tr>`
      )
      .join('');
    const html = `<table><thead><tr><th>No.</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Info</th></tr></thead><tbody>${rows}</tbody></table>`;
    try {
      await navigator.clipboard.writeText(html);
      setCopyMsg('Copied packet list as HTML!');
      window.setTimeout(() => setCopyMsg(null), 2500);
    } catch {
      setCopyMsg('Clipboard denied by browser.');
    }
  };

  const loadBookmarks = async (sid: number) => {
    try {
      const res = await api.wsBookmarks(sid);
      setBookmarks(res.items);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    if (!activeSid) return;
    loadBookmarks(activeSid);
    if (tab === 'packets') loadPackets(activeSid, appliedFilter);
    else if (tab === 'expert') api.wsExpert(activeSid).then(setExpert).catch(() => {});
    else if (tab === 'hierarchy') api.wsProtocolHierarchy(activeSid).then((r) => setHierarchy(r.items)).catch(() => {});
    else if (tab === 'objects') api.wsObjects(activeSid).then(setObjects).catch(() => {});
    else if (tab === 'conversations') {
      if (convView === 'conversations') api.wsConversations(activeSid, convProto).then((r) => setConvs(r.items)).catch(() => {});
      else api.wsEndpoints(activeSid, convProto).then((r) => setEndpoints(r.items)).catch(() => {});
    }
  }, [activeSid, tab, appliedFilter, convProto, convView]);

  const openStream = async (proto: 'tcp' | 'udp' | 'http' | 'tls', id: number, mode: 'ascii' | 'hex' = streamMode) => {
    if (!activeSid) return;
    setStreamProto(proto);
    setStreamId(id);
    setStreamMode(mode);
    setStreamOpen(true);
    setStreamData(null);
    try {
      const res = await api.wsStream({ session_id: activeSid, proto, stream_id: id, mode });
      setStreamData(res);
    } catch {
      setStreamData({ filter: `${proto}.stream eq ${id}`, node0: '', node1: '', chunks: [] });
    }
  };

  const handleAddBookmark = async () => {
    if (!activeSid || !selectedFrame) return;
    await api.wsAddBookmark(activeSid, {
      frame_number: selectedFrame,
      label: bmLabel || 'Note',
      comment: bmComment || `Annotated frame #${selectedFrame}`,
      color: 'amber',
    });
    setBmComment('');
    loadBookmarks(activeSid);
  };

  const bookmarkedFrames = new Set(bookmarks.map((b) => b.frame_number));

  const SUB_TABS: Array<{ id: SubTab; label: string; icon: React.ReactNode }> = [
    { id: 'packets', label: 'Packet Explorer', icon: <Layers className="h-3.5 w-3.5" /> },
    { id: 'expert', label: 'Expert Info', icon: <AlertTriangle className="h-3.5 w-3.5" /> },
    { id: 'conversations', label: 'Conversations & Endpoints', icon: <Network className="h-3.5 w-3.5" /> },
    { id: 'hierarchy', label: 'Protocol Hierarchy', icon: <Filter className="h-3.5 w-3.5" /> },
    { id: 'objects', label: 'HTTP / TLS / DNS Objects', icon: <Globe className="h-3.5 w-3.5" /> },
    { id: 'bookmarks', label: `Bookmarks (${bookmarks.length})`, icon: <Bookmark className="h-3.5 w-3.5" /> },
  ];

  return (
    <div className="space-y-4">
      {/* Top Session Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-400">Capture File:</span>
          <select
            value={activeSid ?? ''}
            onChange={(e) => {
              const id = e.target.value ? Number(e.target.value) : null;
              setActiveSid(id);
              setSelectedFrame(null);
              onSessionChange(id);
            }}
            className="max-w-sm rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
          >
            {sessions.length === 0 && <option value="">No PCAP/PCAPNG captures yet</option>}
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                #{s.id} {s.name} ({formatBytes(s.size_bytes)})
              </option>
            ))}
          </select>
          <button
            onClick={loadSessions}
            className="rounded-lg border border-slate-700 bg-slate-800 p-1.5 text-slate-300 hover:bg-slate-700"
            title="Refresh sessions"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>

        {activeSid && (
          <a
            href={`/api/wireshark/download/${activeSid}`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
          >
            <Download className="h-3.5 w-3.5" /> Download .pcapng
          </a>
        )}
      </div>

      {/* Sub-Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-2">
        {SUB_TABS.map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id)}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              tab === t.id
                ? 'border border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                : 'border border-transparent text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
            }`}
          >
            {t.icon}
            {t.label}
          </button>
        ))}
      </div>

      {!activeSid && (
        <Panel title="No Capture Selected" subtitle="Start a Live Capture or upload a PCAP/PCAPNG file to unlock Wireshark's 3,000+ protocol dissectors.">
          <p className="text-xs text-slate-400">
            Every live capture is automatically saved as a real <code className="font-mono">.pcapng</code> ring file via <code className="font-mono">dumpcap</code> so Display Filters, Follow Stream, Packet Tree, Hex Dump, Expert Info, Conversations, and Protocol Hierarchy work on live traffic.
          </p>
        </Panel>
      )}

      {/* TAB 1: Classic 3-Pane Wireshark Explorer */}
      {activeSid && tab === 'packets' && (
        <div className="space-y-3">
          {/* Display Filter Bar */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-[240px]">
                <Filter className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-emerald-400" />
                <input
                  value={displayFilter}
                  onChange={(e) => setDisplayFilter(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && setAppliedFilter(displayFilter)}
                  placeholder="Wireshark Display Filter (e.g. tcp.flags.syn==1 && !tcp.flags.ack, dns.flags.rcode==3, ip.addr==192.168.1.8)"
                  className={`w-full rounded-lg border bg-slate-950 py-1.5 pl-8 pr-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none ${
                    filterError ? 'border-rose-500' : appliedFilter ? 'border-emerald-500/60' : 'border-slate-700 focus:border-cyan-500'
                  }`}
                />
              </div>
              <button
                onClick={() => setAppliedFilter(displayFilter)}
                className="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Apply Filter
              </button>
              {appliedFilter && (
                <button
                  onClick={() => {
                    setDisplayFilter('');
                    setAppliedFilter('');
                  }}
                  className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-700"
                >
                  Clear
                </button>
              )}
              <span className="font-mono text-[11px] text-slate-400">{totalPackets.toLocaleString()} frames</span>
            </div>

            <div className="mt-2 flex flex-wrap gap-1.5">
              {QUICK_FILTERS.map((qf) => (
                <button
                  key={qf.label}
                  onClick={() => {
                    setDisplayFilter(qf.expr);
                    setAppliedFilter(qf.expr);
                  }}
                  className="rounded border border-slate-700/80 bg-slate-950/70 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-200"
                >
                  {qf.label}
                </button>
              ))}
            </div>
            {filterError && <div className="mt-2 font-mono text-[11px] text-rose-300">{filterError}</div>}
            {!filterError && checkState && !checkState.valid && (
              <div className="mt-1.5 font-mono text-[11px] text-rose-300">Syntax: {checkState.error}</div>
            )}
            {!filterError && checkState?.valid && displayFilter.trim() && (
              <div className="mt-1.5 font-mono text-[10px] text-emerald-400">Valid display filter (sharkd check)</div>
            )}
            {suggestions.length > 0 && (
              <div className="mt-1.5 flex flex-wrap gap-1">
                {suggestions.map((s) => (
                  <button
                    key={s.f}
                    onClick={() => {
                      const parts = displayFilter.split(/(\s+)/);
                      parts[parts.length - 1] = s.f;
                      setDisplayFilter(parts.join(''));
                      setSuggestions([]);
                    }}
                    className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200 hover:bg-cyan-500/20"
                  >
                    {s.f}
                  </button>
                ))}
              </div>
            )}

            {/* Find Packet Toolbar & Copy as HTML */}
            <div className="mt-2.5 flex flex-wrap items-center gap-2 border-t border-slate-800/80 pt-2">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Find:</span>
              <select value={findType} onChange={(e) => setFindType(e.target.value as 'string' | 'hex' | 'display_filter' | 'frame')} className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-200">
                <option value="string">String / UTF-8</option>
                <option value="hex">Hex Bytes</option>
                <option value="display_filter">Display Filter</option>
                <option value="frame">Frame #</option>
              </select>
              <input
                value={findQuery}
                onChange={(e) => setFindQuery(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleFind()}
                placeholder="Search packets (↑/↓ or j/k to navigate)…"
                className="w-56 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-[11px] text-slate-200"
              />
              <button onClick={handleFind} className="rounded border border-cyan-500/35 bg-cyan-500/15 px-2.5 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/25">Find</button>
              <button onClick={handleCopyAsHtml} className="ml-auto rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-700">Copy as HTML</button>
              {(findMsg || copyMsg) && <span className="font-mono text-[10px] text-emerald-300">{findMsg || copyMsg}</span>}
            </div>
          </div>

          {/* Pane 1: Color-Coded Packet List */}
          <div data-lenis-prevent className="max-h-72 overflow-auto rounded-xl border border-slate-800 bg-[#0b101d]">
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="sticky top-0 bg-slate-950 text-slate-400">
                <tr className="border-b border-slate-800">
                  <th className="px-2.5 py-1.5">No.</th>
                  <th className="px-2.5 py-1.5">Time</th>
                  <th className="px-2.5 py-1.5">Source</th>
                  <th className="px-2.5 py-1.5">Destination</th>
                  <th className="px-2.5 py-1.5">Protocol</th>
                  <th className="px-2.5 py-1.5">Len</th>
                  <th className="px-2.5 py-1.5">Info</th>
                  <th className="px-2.5 py-1.5">Stream</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/40">
                {packets.map((p) => {
                  const selected = selectedFrame === p.frame_number;
                  const ruleCls = COLOR_RULE_CLASSES[p.color_rule] || COLOR_RULE_CLASSES.default;
                  return (
                    <tr
                      key={p.frame_number}
                      onClick={() => inspectFrame(activeSid, p.frame_number)}
                      className={`cursor-pointer transition ${ruleCls} ${selected ? 'ring-1 ring-inset ring-cyan-400 !bg-cyan-500/20' : 'hover:brightness-125'}`}
                    >
                      <td className="px-2.5 py-1 text-slate-300">
                        {bookmarkedFrames.has(p.frame_number) && <Bookmark className="mr-1 inline h-3 w-3 text-amber-400" />}
                        {p.frame_number}
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-1 text-slate-400">{p.time_relative.toFixed(4)}</td>
                      <td className="whitespace-nowrap px-2.5 py-1">{p.src}{p.src_port ? `:${p.src_port}` : ''}</td>
                      <td className="whitespace-nowrap px-2.5 py-1">{p.dst}{p.dst_port ? `:${p.dst_port}` : ''}</td>
                      <td className="px-2.5 py-1 font-semibold">{p.protocol}</td>
                      <td className="px-2.5 py-1 text-slate-400">{p.length}</td>
                      <td className="max-w-md truncate px-2.5 py-1 font-sans">{p.info}</td>
                      <td className="whitespace-nowrap px-2.5 py-1">
                        {p.tcp_stream !== null && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              openStream('tcp', p.tcp_stream!);
                            }}
                            className="rounded border border-cyan-500/35 bg-cyan-500/15 px-1.5 py-0.5 text-[10px] text-cyan-200 hover:bg-cyan-500/30"
                          >
                            TCP #{p.tcp_stream}
                          </button>
                        )}
                        {p.udp_stream !== null && p.tcp_stream === null && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              openStream('udp', p.udp_stream!);
                            }}
                            className="rounded border border-indigo-500/35 bg-indigo-500/15 px-1.5 py-0.5 text-[10px] text-indigo-200 hover:bg-indigo-500/30"
                          >
                            UDP #{p.udp_stream}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
                {packets.length === 0 && (
                  <tr>
                    <td colSpan={8} className="py-8 text-center font-sans text-slate-500">
                      No frames matched this display filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Pane 2 & Pane 3: Dissection Tree + Raw Hex/ASCII Bytes */}
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
            <Panel
              title={selectedFrame ? `Packet Details — Frame #${selectedFrame}` : 'Packet Details'}
              subtitle="Full Wireshark protocol dissection tree (tshark -V)"
              action={
                selectedFrame && (
                  <div className="flex items-center gap-1.5">
                    <input
                      value={bmComment}
                      onChange={(e) => setBmComment(e.target.value)}
                      placeholder="Add analyst comment..."
                      className="w-40 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-200"
                    />
                    <button
                      onClick={handleAddBookmark}
                      className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/15 px-2 py-1 text-[11px] text-amber-200 hover:bg-amber-500/25"
                    >
                      <Bookmark className="h-3 w-3" /> Bookmark
                    </button>
                  </div>
                )
              }
            >
              <div data-lenis-prevent className="max-h-80 overflow-auto rounded-lg border border-slate-800 bg-slate-950/70 p-2 font-mono text-[11px]">
                {frameData?.layers.map((layer, idx) => {
                  const open = Boolean(expandedLayers[idx]);
                  return (
                    <div key={idx} className="mb-1">
                      <button
                        onClick={() => setExpandedLayers((prev) => ({ ...prev, [idx]: !open }))}
                        className="flex w-full items-center gap-1.5 rounded px-1.5 py-1 text-left font-semibold text-cyan-200 hover:bg-slate-800/70"
                      >
                        {open ? <ChevronDown className="h-3.5 w-3.5 shrink-0" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0" />}
                        <span className="truncate">{layer.name}</span>
                      </button>
                      {open && (
                        <div className="ml-4 border-l border-slate-800 pl-2">
                          {layer.fields.map((f, fi) => {
                            const hasRange = f.byte_offset !== undefined && f.byte_offset !== null && f.byte_length;
                            const isSelected = hasRange && highlightRange && highlightRange[0] === f.byte_offset && highlightRange[1] === f.byte_offset! + f.byte_length!;
                            return (
                              <div
                                key={fi}
                                onClick={() => hasRange && setHighlightRange([f.byte_offset!, f.byte_offset! + f.byte_length!])}
                                className={`py-0.5 transition ${hasRange ? 'cursor-pointer hover:bg-cyan-500/15' : ''} ${isSelected ? 'rounded bg-cyan-500/25 text-cyan-100' : 'text-slate-300'}`}
                                style={{ paddingLeft: `${f.depth * 12}px` }}
                                title={hasRange ? `Bytes [${f.byte_offset}..${f.byte_offset! + f.byte_length! - 1}]` : undefined}
                              >
                                {f.text}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })}
                {!frameData && <div className="p-4 text-center font-sans text-slate-500">Select a packet frame above to inspect every layer.</div>}
              </div>
            </Panel>

            <Panel
              title={selectedFrame ? `Packet Bytes — Frame #${selectedFrame}` : 'Packet Bytes (Hex + ASCII / UTF-8)'}
              subtitle="Exact wire bytes from tshark -x"
              action={
                <div className="flex gap-1">
                  {(['ascii', 'utf8'] as const).map((m) => (
                    <button key={m} onClick={() => setBytesMode(m)} className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${bytesMode === m ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200' : 'border-slate-700 text-slate-400'}`}>{m}</button>
                  ))}
                </div>
              }
            >
              <div data-lenis-prevent className="max-h-80 overflow-auto rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 font-mono text-[11px] leading-relaxed">
                {frameData?.hex_lines.map((hl) => {
                  const rowStart = parseInt(hl.offset, 16);
                  const hexTokens = hl.hex.split(/\s+/).filter(Boolean);
                  const decoded =
                    bytesMode === 'utf8'
                      ? (() => {
                          try {
                            const bytes = hexTokens.map((h) => parseInt(h, 16));
                            return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes)).replace(/[\x00-\x1f\x7f]/g, '·');
                          } catch {
                            return hl.ascii;
                          }
                        })()
                      : hl.ascii;
                  return (
                    <div key={hl.offset} className="grid grid-cols-[44px_1fr_130px] gap-2 whitespace-pre">
                      <span className="text-slate-500">{hl.offset}</span>
                      <span>
                        {hexTokens.map((tok, ti) => {
                          const pos = rowStart + ti;
                          const hlByte = highlightRange && pos >= highlightRange[0] && pos < highlightRange[1];
                          return (
                            <span
                              key={ti}
                              className={hlByte ? 'rounded bg-cyan-400/35 px-0.5 text-white' : 'text-cyan-300'}
                            >
                              {tok}{' '}
                            </span>
                          );
                        })}
                      </span>
                      <span className="border-l border-slate-800 pl-2">
                        {decoded.split('').map((ch, ci) => {
                          const pos = rowStart + ci;
                          const hlByte = highlightRange && pos >= highlightRange[0] && pos < highlightRange[1];
                          return (
                            <span key={ci} className={hlByte ? 'bg-cyan-400/35 text-white' : 'text-emerald-300/90'}>
                              {ch}
                            </span>
                          );
                        })}
                      </span>
                    </div>
                  );
                })}
                {!frameData && <div className="p-4 text-center font-sans text-slate-500">Select a packet frame above to view raw hex & ASCII bytes.</div>}
              </div>
            </Panel>
          </div>

          {/* Packet Diagram Visual Header Layout */}
          {diagram.length > 0 && (
            <Panel title={`Packet Diagram — Frame #${selectedFrame}`} subtitle="Visual protocol header field layout">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                {diagram.map((blk, i) => (
                  <div key={i} className="rounded-lg border border-slate-700/90 bg-slate-950/70 p-2.5">
                    <div className="mb-1.5 font-mono text-[11px] font-semibold text-cyan-300">{blk.layer}</div>
                    <div className="grid grid-cols-2 gap-1 font-mono text-[10px]">
                      {blk.fields.map((f, fi) => (
                        <div key={fi} className="rounded border border-slate-800 bg-slate-900/90 px-2 py-1">
                          <div className="truncate text-slate-500">{f.name}</div>
                          <div className="truncate text-slate-100">{f.value}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          )}
        </div>
      )}

      {/* TAB 2: Expert Info */}
      {activeSid && tab === 'expert' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {(['Errors', 'Warns', 'Notes', 'Chats'] as const).map((level) => (
              <div key={level} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
                <div className="text-xs uppercase tracking-wider text-slate-400">{level}</div>
                <div className={`mt-1 font-mono text-2xl font-semibold ${
                  level === 'Errors' ? 'text-rose-400' : level === 'Warns' ? 'text-amber-300' : level === 'Notes' ? 'text-sky-300' : 'text-slate-300'
                }`}>
                  {expert?.counts?.[level] ?? 0}
                </div>
              </div>
            ))}
          </div>
          {(['Errors', 'Warns', 'Notes', 'Chats'] as const).map((level) => {
            const rows = expert?.sections?.[level] || [];
            if (rows.length === 0) return null;
            return (
              <Panel key={level} title={`Expert ${level}`} subtitle={`${rows.length} unique condition(s)`}>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr><th className="py-2 pr-3">Count</th><th className="py-2 pr-3">Group</th><th className="py-2 pr-3">Protocol</th><th className="py-2">Summary</th></tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {rows.map((r, i) => (
                        <tr key={i}>
                          <td className="py-2 pr-3 font-mono text-slate-200">{r.frequency}</td>
                          <td className="py-2 pr-3 text-slate-400">{r.group}</td>
                          <td className="py-2 pr-3 font-mono text-cyan-300">{r.protocol}</td>
                          <td className="py-2 text-slate-200">{r.summary}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
            );
          })}
        </div>
      )}

      {/* TAB 3: Conversations & Endpoints */}
      {activeSid && tab === 'conversations' && (
        <Panel
          title={convView === 'conversations' ? 'Network Conversations' : 'Network Endpoints'}
          subtitle="Powered by tshark -z conv / -z endpoints"
          action={
            <div className="flex flex-wrap gap-2">
              {(['conversations', 'endpoints'] as const).map((v) => (
                <button
                  key={v}
                  onClick={() => setConvView(v)}
                  className={`rounded-lg border px-2.5 py-1 text-xs capitalize ${convView === v ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200' : 'border-slate-700 text-slate-400'}`}
                >
                  {v}
                </button>
              ))}
              <select value={convProto} onChange={(e) => setConvProto(e.target.value as 'tcp' | 'udp' | 'ip' | 'ipv6')} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-200">
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="ip">IPv4</option>
                <option value="ipv6">IPv6</option>
              </select>
            </div>
          }
        >
          {convView === 'conversations' ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Address A</th>
                    <th className="py-2 pr-3">Address B</th>
                    <th className="py-2 pr-3">Frames (A↔B)</th>
                    <th className="py-2 pr-3">Total Bytes</th>
                    <th className="py-2">Duration (s)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {convs.map((c, idx) => (
                    <tr key={idx} className="hover:bg-slate-800/40">
                      <td className="py-1.5 pr-3 text-slate-200">{c.src}</td>
                      <td className="py-1.5 pr-3 text-slate-200">{c.dst}</td>
                      <td className="py-1.5 pr-3 text-slate-300">{c.total_frames} <span className="text-slate-500">({c.frames_out}/{c.frames_in})</span></td>
                      <td className="py-1.5 pr-3 text-cyan-300">{formatBytes(c.total_bytes)}</td>
                      <td className="py-1.5 text-slate-400">{c.duration.toFixed(3)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Address</th>
                    <th className="py-2 pr-3">Packets</th>
                    <th className="py-2 pr-3">Bytes</th>
                    <th className="py-2 pr-3">TX</th>
                    <th className="py-2">RX</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {endpoints.map((ep, idx) => (
                    <tr key={idx} className="hover:bg-slate-800/40">
                      <td className="py-1.5 pr-3 text-slate-200">{ep.address}</td>
                      <td className="py-1.5 pr-3 text-slate-300">{ep.packets}</td>
                      <td className="py-1.5 pr-3 text-cyan-300">{formatBytes(ep.bytes)}</td>
                      <td className="py-1.5 pr-3 text-emerald-300">{formatBytes(ep.tx_bytes)}</td>
                      <td className="py-1.5 text-violet-300">{formatBytes(ep.rx_bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 4: Protocol Hierarchy */}
      {activeSid && tab === 'hierarchy' && (
        <Panel title="Protocol Hierarchy Statistics" subtitle="Exact nested protocol tree from tshark -z io,phs">
          <div className="space-y-1.5 font-mono text-xs">
            {hierarchy.map((node, idx) => (
              <div key={idx} className="flex items-center gap-3 rounded bg-slate-950/60 px-3 py-1.5">
                <div className="min-w-[180px] text-cyan-200" style={{ paddingLeft: `${node.depth * 18}px` }}>
                  {node.depth > 0 && <span className="mr-1.5 text-slate-600">└</span>}
                  {node.protocol}
                </div>
                <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-800">
                  <div className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-indigo-400" style={{ width: `${Math.max(1, node.pct)}%` }} />
                </div>
                <div className="w-24 text-right text-slate-300">{node.frames} ({node.pct}%)</div>
                <div className="w-20 text-right text-slate-500">{formatBytes(node.bytes)}</div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      {/* TAB 5: Extracted Objects */}
      {activeSid && tab === 'objects' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          <Panel title="HTTP Requests" subtitle={`${objects?.http_requests.length ?? 0} request(s)`}>
            <div className="max-h-72 overflow-auto text-xs">
              <table className="w-full text-left font-mono">
                <thead className="border-b border-slate-800 text-slate-400"><tr><th className="py-1.5 pr-2">Frame</th><th className="py-1.5 pr-2">Method</th><th className="py-1.5 pr-2">Host</th><th className="py-1.5">URI</th></tr></thead>
                <tbody className="divide-y divide-slate-800/60">
                  {(objects?.http_requests || []).map((r, i) => (
                    <tr key={i} className="cursor-pointer hover:bg-slate-800/50" onClick={() => { setTab('packets'); inspectFrame(activeSid, r.frame_number); }}>
                      <td className="py-1.5 pr-2 text-cyan-300">#{r.frame_number}</td>
                      <td className="py-1.5 pr-2 text-emerald-300">{r.method}</td>
                      <td className="py-1.5 pr-2 text-slate-200">{r.host}</td>
                      <td className="truncate py-1.5 text-slate-400">{r.uri}</td>
                    </tr>
                  ))}
                  {!objects?.http_requests.length && <tr><td colSpan={4} className="py-6 text-center font-sans text-slate-500">No cleartext HTTP requests found.</td></tr>}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel title="TLS Server Names (SNI)" subtitle={`${objects?.tls_sni.length ?? 0} unique host(s)`}>
            <div className="max-h-72 overflow-auto text-xs">
              <table className="w-full text-left font-mono">
                <thead className="border-b border-slate-800 text-slate-400"><tr><th className="py-1.5">Server Name (SNI)</th><th className="py-1.5 text-right">Handshakes</th></tr></thead>
                <tbody className="divide-y divide-slate-800/60">
                  {(objects?.tls_sni || []).map((s) => (
                    <tr key={s.server_name}><td className="py-1.5 text-violet-200">{s.server_name}</td><td className="py-1.5 text-right text-slate-300">{s.count}</td></tr>
                  ))}
                  {!objects?.tls_sni.length && <tr><td colSpan={2} className="py-6 text-center font-sans text-slate-500">No TLS ClientHello SNI captured yet.</td></tr>}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel title="DNS Queries & Responses" subtitle={`${objects?.dns_queries.length ?? 0} record(s)`} className="xl:col-span-2">
            <div className="max-h-72 overflow-auto text-xs">
              <table className="w-full text-left font-mono">
                <thead className="border-b border-slate-800 text-slate-400"><tr><th className="py-1.5 pr-3">Frame</th><th className="py-1.5 pr-3">Source</th><th className="py-1.5 pr-3">Query</th><th className="py-1.5 pr-3">Type</th><th className="py-1.5">RCODE</th></tr></thead>
                <tbody className="divide-y divide-slate-800/60">
                  {(objects?.dns_queries || []).map((d, i) => (
                    <tr key={i} className={`cursor-pointer hover:bg-slate-800/50 ${d.rcode === 3 ? 'bg-rose-500/10' : ''}`} onClick={() => { setTab('packets'); inspectFrame(activeSid, d.frame_number); }}>
                      <td className="py-1.5 pr-3 text-cyan-300">#{d.frame_number}</td>
                      <td className="py-1.5 pr-3 text-slate-300">{d.src_ip}</td>
                      <td className="py-1.5 pr-3 text-slate-100">{d.query}</td>
                      <td className="py-1.5 pr-3 text-sky-300">{d.qtype}</td>
                      <td className={`py-1.5 ${d.rcode === 3 ? 'font-semibold text-rose-300' : 'text-slate-400'}`}>{d.rcode === 3 ? 'NXDOMAIN' : d.rcode ?? 'Query'}</td>
                    </tr>
                  ))}
                  {!objects?.dns_queries.length && <tr><td colSpan={5} className="py-6 text-center font-sans text-slate-500">No DNS queries found.</td></tr>}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 6: Bookmarks */}
      {activeSid && tab === 'bookmarks' && (
        <Panel title="Packet Bookmarks & Comments" subtitle="Persisted analyst annotations in SQLite">
          <div className="space-y-2">
            {bookmarks.map((b) => (
              <div key={b.id} className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs">
                <div className="cursor-pointer" onClick={() => { setTab('packets'); inspectFrame(activeSid, b.frame_number); }}>
                  <span className="font-mono font-semibold text-amber-300">Frame #{b.frame_number}</span>
                  <span className="ml-2 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">{b.label}</span>
                  <p className="mt-0.5 text-slate-300">{b.comment}</p>
                </div>
                <button
                  onClick={async () => {
                    await api.wsDeleteBookmark(b.id);
                    loadBookmarks(activeSid);
                  }}
                  className="rounded p-1.5 text-slate-400 hover:bg-rose-500/20 hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
            {bookmarks.length === 0 && <p className="py-6 text-center text-xs text-slate-500">No bookmarked frames yet. Click any packet in Packet Explorer and click Bookmark.</p>}
          </div>
        </Panel>
      )}

      {/* Follow Stream Modal */}
      {streamOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
          <div className="flex max-h-[85vh] w-full max-w-4xl flex-col rounded-2xl border border-slate-700 bg-[#0b101d] shadow-2xl">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3.5">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <MessageSquare className="h-4 w-4 text-cyan-400" />
                  Follow {streamProto.toUpperCase()} Stream #{streamId}
                </h3>
                {streamData && (
                  <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                    <span className="text-cyan-300">{streamData.node0 || 'Client'}</span> ↔ <span className="text-rose-300">{streamData.node1 || 'Server'}</span> · {streamData.filter}
                  </p>
                )}
              </div>
              <div className="flex items-center gap-2">
                {onToggleMask && (
                  <button
                    onClick={onToggleMask}
                    className={`rounded border px-2 py-1 text-[10px] font-semibold ${
                      maskSensitive
                        ? 'border-emerald-500/40 bg-emerald-500/20 text-emerald-200'
                        : 'border-slate-700 text-slate-400'
                    }`}
                  >
                    Mask Auth & Cookies: {maskSensitive ? 'ON' : 'OFF'}
                  </button>
                )}
                {(['ascii', 'hex'] as const).map((m) => (
                  <button
                    key={m}
                    onClick={() => openStream(streamProto, streamId, m)}
                    className={`rounded border px-2.5 py-1 font-mono text-[11px] uppercase ${streamMode === m ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200' : 'border-slate-700 text-slate-400'}`}
                  >
                    {m}
                  </button>
                ))}
                <button onClick={() => setStreamOpen(false)} className="rounded border border-slate-700 p-1 text-slate-400 hover:text-white">
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div data-lenis-prevent className="flex-1 overflow-auto p-4 font-mono text-xs">
              {streamData?.chunks.map((c, idx) => (
                <div
                  key={idx}
                  className={`mb-2 rounded-lg border p-3 whitespace-pre-wrap break-all ${
                    c.direction === 'client'
                      ? 'border-cyan-500/25 bg-cyan-500/10 text-cyan-100'
                      : 'border-rose-500/25 bg-rose-500/10 text-rose-100'
                  }`}
                >
                  <div className="mb-1 text-[10px] font-semibold uppercase opacity-75">
                    {c.direction === 'client' ? `Client → Server (${c.bytes} B)` : `Server → Client (${c.bytes} B)`}
                  </div>
                  {streamMode === 'ascii' ? maskSensitiveText(c.content, maskSensitive) : c.content}
                </div>
              ))}
              {streamData && streamData.chunks.length === 0 && (
                <div className="py-12 text-center font-sans text-slate-500">No payload bytes recorded in this stream (handshake/control only).</div>
              )}
              {!streamData && <div className="py-12 text-center font-sans text-slate-500">Reconstructing stream…</div>}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
