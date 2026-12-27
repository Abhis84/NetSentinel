import type {
  AlertRecord,
  AlertStatus,
  CaptureSession,
  DashboardSummary,
  ExportLogItem,
  FlowRecord,
  HealthStatus,
  IPTag,
  MLStatus,
  PacketRecord,
  PcapFileInfo,
  ProtocolDistribution,
  SuspiciousIPRecord,
} from '../types/api';

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...options,
    headers: {
      ...(options?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(options?.headers || {}),
    },
  });
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const json = await res.json();
      detail = json.detail || json.error || detail;
    } catch {
      const text = await res.text();
      if (text) detail = text.slice(0, 200);
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<HealthStatus>('/api/health'),

  interfaces: () =>
    request<import('../types/api').InterfaceInfo>('/api/capture/interfaces'),

  startCapture: (payload: { interface: string; session_name?: string; bpf_filter?: string }) =>
    request<{ session_id: number; interface: string; capture_engine?: string; status: string }>('/api/capture/start', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  stopCapture: () => request('/api/capture/stop', { method: 'POST' }),

  sessions: () => request<CaptureSession[]>('/api/capture/sessions'),

  summary: (sessionId?: number | null) =>
    request<DashboardSummary>(sessionId ? `/api/dashboard/summary?session_id=${sessionId}` : '/api/dashboard/summary'),

  protocols: (sessionId?: number | null) =>
    request<ProtocolDistribution>(sessionId ? `/api/protocols?session_id=${sessionId}` : '/api/protocols'),

  packets: (params: {
    session_id?: number | null;
    protocol?: string;
    ip?: string;
    port?: string;
    flagged_only?: boolean;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.session_id) qs.set('session_id', String(params.session_id));
    if (params.protocol && params.protocol !== 'ALL') qs.set('protocol', params.protocol);
    if (params.ip?.trim()) qs.set('ip', params.ip.trim());
    if (params.port?.trim() && /^\d+$/.test(params.port.trim())) qs.set('port', params.port.trim());
    if (params.flagged_only) qs.set('flagged_only', 'true');
    qs.set('limit', String(params.limit ?? 150));
    return request<{ total: number; items: PacketRecord[] }>(`/api/packets?${qs.toString()}`);
  },

  flows: (sessionId?: number | null, limit = 100) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (sessionId) qs.set('session_id', String(sessionId));
    return request<{ items: FlowRecord[] }>(`/api/flows?${qs.toString()}`);
  },

  alerts: (params: {
    session_id?: number | null;
    severity?: string;
    status?: string;
    alert_type?: string;
    search?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.session_id) qs.set('session_id', String(params.session_id));
    if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
    if (params.status && params.status !== 'all') qs.set('status', params.status);
    if (params.alert_type && params.alert_type !== 'all') qs.set('alert_type', params.alert_type);
    if (params.search?.trim()) qs.set('search', params.search.trim());
    qs.set('limit', String(params.limit ?? 150));
    return request<{ total: number; items: AlertRecord[] }>(`/api/alerts?${qs.toString()}`);
  },

  alertDetail: (id: number) =>
    request<{ alert: AlertRecord; flow: FlowRecord | null }>(`/api/alerts/${id}`),

  patchAlert: (id: number, payload: { status?: AlertStatus; analyst_notes?: string }) =>
    request<AlertRecord>(`/api/alerts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  ips: (params?: { tag?: string; scope?: string; sort?: string; min_risk?: number }) => {
    const qs = new URLSearchParams();
    if (params?.tag && params.tag !== 'all') qs.set('tag', params.tag);
    if (params?.scope && params.scope !== 'all') qs.set('scope', params.scope);
    if (params?.sort) qs.set('sort', params.sort);
    if (params?.min_risk !== undefined && params.min_risk > 0) qs.set('min_risk', String(params.min_risk));
    return request<{ items: SuspiciousIPRecord[]; top_talkers: SuspiciousIPRecord[] }>(
      `/api/ips?${qs.toString()}`
    );
  },

  patchIp: (ip: string, payload: { tag?: IPTag; analyst_notes?: string }) =>
    request<SuspiciousIPRecord>(`/api/ips/${encodeURIComponent(ip)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  pcapFiles: () =>
    request<{ files: PcapFileInfo[]; replay: { running: boolean; status: string; session_id: number | null; file_name: string | null; progress: number } }>('/api/pcap/files'),

  uploadPcap: (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return request<{
      session_id: number;
      stored_file: string;
      original_file: string;
      status: string;
      packet_count: number;
      byte_count: number;
      flow_count: number;
      alert_count: number;
    }>('/api/pcap/upload', { method: 'POST', body: fd });
  },

  startReplay: (payload: { file_name: string; source: 'sample' | 'upload'; speed: number }) =>
    request<{ session_id: number; name: string; file_name: string; speed: number; status: string }>(
      '/api/replay/start',
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  stopReplay: () => request('/api/replay/stop', { method: 'POST' }),

  mlStatus: () => request<MLStatus>('/api/ml/status'),

  retrainML: (samples_per_class = 500, if_contamination = 0.08) =>
    request<{ status: string; run_id: number; metrics: MLStatus['metrics'] }>('/api/ml/retrain', {
      method: 'POST',
      body: JSON.stringify({ samples_per_class, if_contamination }),
    }),

  retrainMLCsv: (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return request<{ status: string; run_id: number; metrics: MLStatus['metrics'] }>('/api/ml/retrain-csv', {
      method: 'POST',
      body: fd,
    });
  },

  exportHistory: () => request<{ items: ExportLogItem[] }>('/api/reports/history'),

  exportReport: async (params: {
    format: 'csv' | 'json' | 'pdf';
    session_id?: number | null;
    severity?: string;
    status?: string;
  }) => {
    const qs = new URLSearchParams({ format: params.format });
    if (params.session_id) qs.set('session_id', String(params.session_id));
    if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
    if (params.status && params.status !== 'all') qs.set('status', params.status);
    const res = await fetch(`/api/reports/export?${qs.toString()}`, { method: 'POST' });
    if (!res.ok) {
      throw new Error(`Report export failed (${res.status})`);
    }
    const blob = await res.blob();
    const disposition = res.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^"]+)"?/);
    const filename = match ? match[1] : `netsentinel_report.${params.format}`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return { filename, format: res.headers.get('X-NetSentinel-Format') || params.format };
  },

  wsSessions: () =>
    request<{
      items: Array<{
        id: number;
        name: string;
        source_type: string;
        interface_or_file: string;
        status: string;
        packet_count: number;
        alert_count: number;
        size_bytes: number;
        started_at: string;
      }>;
    }>('/api/wireshark/sessions'),

  wsPackets: (params: { session_id?: number | null; filter?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    if (params.session_id) qs.set('session_id', String(params.session_id));
    if (params.filter?.trim()) qs.set('filter', params.filter.trim());
    qs.set('limit', String(params.limit ?? 200));
    qs.set('offset', String(params.offset ?? 0));
    return request<{
      session_id: number;
      session_name: string;
      error: string | null;
      filter: string;
      total: number;
      items: Array<{
        frame_number: number;
        time_relative: number;
        time_epoch: number;
        src: string;
        dst: string;
        src_port: number | null;
        dst_port: number | null;
        tcp_flags: string | null;
        tcp_stream: number | null;
        udp_stream: number | null;
        protocol: string;
        length: number;
        info: string;
        color_rule: string;
      }>;
    }>(`/api/wireshark/packets?${qs.toString()}`);
  },

  wsFrame: (frameNumber: number, sessionId?: number | null) =>
    request<{
      session_id: number;
      frame_number: number;
      layers: Array<{ name: string; fields: Array<{ text: string; depth: number }> }>;
      raw_hex_text: string;
      hex_lines: Array<{ offset: string; hex: string; ascii: string }>;
    }>(`/api/wireshark/frame/${frameNumber}${sessionId ? `?session_id=${sessionId}` : ''}`),

  wsStream: (params: { session_id?: number | null; proto: 'tcp' | 'udp' | 'http' | 'tls'; stream_id: number; mode: 'ascii' | 'hex' }) => {
    const qs = new URLSearchParams({
      proto: params.proto,
      stream_id: String(params.stream_id),
      mode: params.mode,
    });
    if (params.session_id) qs.set('session_id', String(params.session_id));
    return request<{
      protocol: string;
      mode: string;
      stream_id: number;
      filter: string;
      node0: string;
      node1: string;
      chunk_count: number;
      chunks: Array<{ direction: 'client' | 'server'; bytes: number; content: string }>;
    }>(`/api/wireshark/stream?${qs.toString()}`);
  },

  wsExpert: (sessionId?: number | null) =>
    request<{
      counts: Record<string, number>;
      sections: Record<string, Array<{ frequency: number; group: string; protocol: string; summary: string }>>;
    }>(`/api/wireshark/expert${sessionId ? `?session_id=${sessionId}` : ''}`),

  wsProtocolHierarchy: (sessionId?: number | null) =>
    request<{
      items: Array<{ protocol: string; depth: number; frames: number; bytes: number; pct: number }>;
    }>(`/api/wireshark/protocol-hierarchy${sessionId ? `?session_id=${sessionId}` : ''}`),

  wsConversations: (sessionId?: number | null, proto = 'tcp') =>
    request<{
      items: Array<{
        src: string;
        dst: string;
        frames_in: number;
        bytes_in: number;
        frames_out: number;
        bytes_out: number;
        total_frames: number;
        total_bytes: number;
        rel_start: number;
        duration: number;
      }>;
    }>(`/api/wireshark/conversations?proto=${proto}${sessionId ? `&session_id=${sessionId}` : ''}`),

  wsEndpoints: (sessionId?: number | null, proto = 'ip') =>
    request<{
      items: Array<{
        address: string;
        packets: number;
        bytes: number;
        tx_packets: number;
        tx_bytes: number;
        rx_packets: number;
        rx_bytes: number;
      }>;
    }>(`/api/wireshark/endpoints?proto=${proto}${sessionId ? `&session_id=${sessionId}` : ''}`),

  wsObjects: (sessionId?: number | null) =>
    request<{
      http_requests: Array<{ frame_number: number; src_ip: string; host: string; method: string; uri: string; user_agent: string }>;
      tls_sni: Array<{ server_name: string; count: number }>;
      dns_queries: Array<{ frame_number: number; src_ip: string; query: string; qtype: string; rcode: number | null }>;
    }>(`/api/wireshark/objects${sessionId ? `?session_id=${sessionId}` : ''}`),

  wsBookmarks: (sessionId: number) =>
    request<{
      items: Array<{ id: number; session_id: number; frame_number: number; label: string; comment: string; color: string; created_at: string }>;
    }>(`/api/wireshark/bookmarks/${sessionId}`),

  wsAddBookmark: (sessionId: number, payload: { frame_number: number; label: string; comment: string; color: string }) =>
    request(`/api/wireshark/bookmarks/${sessionId}`, { method: 'POST', body: JSON.stringify(payload) }),

  wsDeleteBookmark: (bookmarkId: number) =>
    request(`/api/wireshark/bookmarks/${bookmarkId}`, { method: 'DELETE' }),

  analyzePcap: (sessionId: number) =>
    request<import('../types/api').PcapAnalysisReport>(`/api/pcap/${sessionId}/analyze`, { method: 'POST' }),

  getPcapAnalysis: (sessionId: number) =>
    request<import('../types/api').PcapAnalysisReport>(`/api/pcap/${sessionId}/analysis`),
};
