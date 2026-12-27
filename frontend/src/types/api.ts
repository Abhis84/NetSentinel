export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';
export type AlertStatus = 'New' | 'Investigating' | 'Resolved' | 'False Positive';
export type IPScope = 'private' | 'public' | 'loopback' | 'multicast' | 'reserved';
export type IPTag = 'none' | 'allowlist' | 'watchlist';

export interface HealthStatus {
  status: string;
  database: { connected: boolean; path: string };
  tshark: {
    available: boolean;
    version: string | null;
    live_capture_ready: boolean;
    message: string;
  };
  ml_model: {
    loaded: boolean;
    dataset_source: string | null;
    is_synthetic: boolean;
    rf_f1_macro: number | null;
  };
  capture: CaptureState;
  replay: ReplayState;
  ws_clients: number;
}

export interface CaptureState {
  running: boolean;
  status: string;
  session_id: number | null;
  interface: string | null;
  capture_engine?: string;
  live_packets?: number;
  live_pps?: number;
  live_bps?: number;
  last_error: string | null;
}

export interface InterfaceInfo {
  available: boolean;
  version: string | null;
  live_capture_ready: boolean;
  default_interface: string | null;
  message: string;
  interfaces: Array<{ id: string; name: string; description: string }>;
  capture_state: CaptureState;
}

export interface ReplayState {
  running: boolean;
  status: string;
  session_id: number | null;
  file_name: string | null;
  progress: number;
}

export interface CaptureSession {
  id: number;
  name: string;
  source_type: 'live' | 'upload' | 'replay';
  interface_or_file: string;
  status: string;
  speed_multiplier: number | null;
  packet_count: number;
  byte_count: number;
  flow_count: number;
  alert_count: number;
  started_at: string;
  ended_at: string | null;
  error_message: string | null;
}

export interface PacketRecord {
  id: number;
  session_id: number;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  length: number;
  tcp_flags: string | null;
  info: string;
  dns_query?: string | null;
  dns_qtype?: string | null;
  dns_rcode?: number | null;
  is_flagged: boolean;
}

export interface FlowRecord {
  id: number;
  session_id: number;
  window_start: string;
  window_end: string;
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  packet_count: number;
  byte_count: number;
  duration_ms: number;
  features: Record<string, number>;
  rf_label: string | null;
  rf_confidence: number | null;
  if_anomaly_score: number | null;
  rule_hits: string[];
}

export interface AlertRecord {
  id: number;
  session_id: number;
  flow_id?: number | null;
  timestamp: string;
  alert_type: string;
  severity: Severity;
  src_ip: string;
  dst_ip: string | null;
  dst_port?: number | null;
  detection_source: 'Rule' | 'ML' | 'Hybrid';
  rf_prediction?: string | null;
  rf_confidence?: number | null;
  if_anomaly_score?: number | null;
  composite_score: number;
  title: string;
  explanation?: string;
  evidence?: Record<string, unknown>;
  status: AlertStatus;
  analyst_notes?: string;
  updated_at?: string;
}

export interface SuspiciousIPRecord {
  ip: string;
  ip_scope: IPScope;
  risk_score: number;
  alert_count: number;
  total_packets: number;
  total_bytes: number;
  targeted_ports: number[];
  threat_types: Record<string, number>;
  tag: IPTag;
  analyst_notes: string;
  first_seen: string;
  last_seen: string;
}

export interface DashboardSummary {
  kpis: {
    total_packets: number;
    total_bytes: number;
    total_flows: number;
    total_alerts: number;
    open_alerts: number;
    suspicious_ips: number;
    avg_risk_score: number;
    anomaly_rate_pct: number;
    sessions_count: number;
  };
  severity_breakdown: Record<Severity, number>;
  alert_types: Record<string, number>;
  timeline: Array<{ time: string; packets: number; bytes: number; alerts: number }>;
  recent_alerts: AlertRecord[];
  top_ips: Array<{
    ip: string;
    ip_scope: IPScope;
    risk_score: number;
    alert_count: number;
    total_packets: number;
    tag: IPTag;
  }>;
  ml_badge: {
    dataset_source: string;
    is_synthetic: boolean;
    rf_f1_macro: number;
  };
  live_state: CaptureState;
  replay_state: ReplayState;
}

export interface ProtocolDistribution {
  total_packets: number;
  total_bytes: number;
  breakdown: Array<{
    protocol: string;
    packets: number;
    bytes: number;
    packet_pct: number;
    byte_pct: number;
  }>;
  trend: Array<Record<string, string | number>>;
}

export interface PcapFileInfo {
  name: string;
  source: 'sample' | 'upload';
  size_bytes: number;
  modified_at: string;
}

export interface MLStatus {
  loaded: boolean;
  artifacts_dir: string;
  feature_count: number;
  feature_columns: string[];
  metrics: {
    trained_at?: string;
    dataset_source?: string;
    is_synthetic?: boolean;
    warning?: string;
    sample_count?: number;
    train_count?: number;
    test_count?: number;
    labels?: string[];
    rf_accuracy?: number;
    rf_precision_macro?: number;
    rf_recall_macro?: number;
    rf_f1_macro?: number;
    per_class_metrics?: Record<string, { precision: number; recall: number; f1: number; support: number }>;
    confusion_matrix?: { labels: string[]; matrix: number[][] };
    feature_importances?: Array<{ feature: string; importance: number }>;
    if_contamination?: number;
  };
  runs: Array<{
    id: number;
    trained_at: string;
    dataset_source: string;
    is_synthetic: boolean;
    sample_count: number;
    rf_accuracy: number;
    rf_precision_macro: number;
    rf_recall_macro: number;
    rf_f1_macro: number;
    if_contamination: number;
    is_active: boolean;
  }>;
}

export interface ExportLogItem {
  id: number;
  session_id: number | null;
  format: string;
  file_name: string;
  file_size_bytes: number;
  record_count: number;
  filters: Record<string, unknown>;
  created_at: string;
}

export interface WSEvent {
  type: 'packet_batch' | 'metrics_tick' | 'alert' | 'session_status' | 'pong';
  data: Record<string, unknown>;
}

export interface PcapAnalysisReport {
  session_id: number;
  generated_at: string;
  summary_headline: string;
  integrity: {
    file_name: string;
    format: string;
    sha256: string;
    size_bytes: number;
    packet_count: number;
    duration_seconds: number;
    link_layer: string;
    snaplen: string | null;
    interfaces: string[];
    capture_comments: string[];
    truncation_warning: boolean;
    dropped_packets: number;
    out_of_order_packets: number;
    duplicate_packets: number;
    capinfos_raw: string;
  };
  protocols: {
    hierarchy: Array<{ protocol: string; depth: number; frames: number; bytes: number; pct: number }>;
    top_conversations: Array<{
      src?: string;
      dst?: string;
      frames_in?: number;
      frames_out?: number;
      total_frames?: number;
      total_bytes?: number;
      duration?: number;
    }>;
    top_endpoints: Array<{
      address?: string;
      packets?: number;
      bytes?: number;
      vendor?: string;
      ip_scope?: string;
    }>;
  };
  diagnostics: {
    rate_buckets: Array<{ bucket_sec: number; packets: number; bytes: number }>;
    iat_stats_ms: Record<string, number>;
    tcp_retransmissions: number;
    tcp_duplicate_acks: number;
    tcp_zero_windows: number;
    tcp_resets: number;
    tcp_fins: number;
    tcp_syns: number;
    tcp_synacks: number;
    rst_fin_ratio: number;
    avg_rtt_ms: number | null;
  };
  applications: {
    dns_total_queries: number;
    dns_nxdomain_count: number;
    dns_nxdomain_ratio: number;
    dns_unusual_qtypes: Record<string, number>;
    dns_max_query_len: number;
    dns_high_entropy_count: number;
    dns_samples: Array<{ query: string; qtype: string; rcode: number | null; entropy: number }>;
    tls_sni_hosts: Array<{ server_name: string; count: number }>;
    extracted_objects: Record<string, unknown>;
    decryption_enabled: boolean;
    decryption_badge: string;
    redact_sensitive_headers: boolean;
  };
  findings: Array<{
    alert_id: number;
    alert_type: string;
    severity: string;
    src_ip: string;
    dst_ip: string | null;
    dst_port: number | null;
    detection_source: string;
    composite_score: number;
    count: number;
    first_seen: string | null;
    last_seen: string | null;
    mitre_tactic: string;
    mitre_technique_id: string;
    title: string;
    explanation: string;
    inspector_filter: string;
    remediation: {
      advice?: string;
      commands?: {
        linux_ufw?: string;
        linux_iptables?: string;
        windows_netsh?: string;
      };
      links?: Record<string, string>;
    };
  }>;
}
