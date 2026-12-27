"""Centralized configuration for NetSentinel."""

from __future__ import annotations

from pathlib import Path
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server & CORS
    netsentinel_host: str = "127.0.0.1"
    netsentinel_port: int = 8000
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:4173,http://127.0.0.1:4173"
    )

    # Storage paths
    database_path: str = "data/netsentinel.db"
    duckdb_path: str = "data/duckdb/netsentinel.duckdb"
    upload_dir: str = "data/uploads"
    sample_dir: str = "data/samples"
    export_dir: str = "data/exports"
    live_capture_dir: str = "data/live_captures"
    config_dir: str = "data/config"
    keys_dir: str = "data/keys"
    plugins_dir: str = "data/plugins"
    lua_scripts_dir: str = "data/lua_scripts"
    geoip_db_path: str = ""
    ml_artifacts_dir: str = "ml/artifacts"
    max_upload_mb: int = 50
    sharkd_max_sessions: int = 4
    sharkd_socket_dir: str = "/tmp"
    sharkd_tcp_port: int = 4446

    # Ring buffer, compression & retention quotas
    ring_buffer_filesize_kb: int = 100000  # 100 MB per segment
    ring_buffer_files: int = 10
    compress_live_captures: bool = True
    max_capture_storage_mb: int = 2048
    retention_days: int = 7
    persist_raw_packets_in_sqlite: bool = False
    wal_checkpoint_interval_seconds: int = 300
    cleanup_interval_seconds: int = 600

    # Optional LAN API Token / UI PIN (empty = disabled for local dev)
    api_token: str = ""

    # Optional per-session TLS/QUIC decryption defaults (strictly OFF / metadata-only by default)
    decryption_enabled: bool = False
    decryption_redact_sensitive_headers: bool = True
    decryption_auto_clear_on_session_end: bool = True
    decryption_key_ttl_minutes: int = 60

    # Flow windowing
    flow_window_seconds: int = 5
    flow_slide_seconds: int = 5
    baseline_windows: int = 6

    # Rule / Heuristic Thresholds
    portscan_unique_ports: int = 12
    portscan_unique_hosts: int = 8
    portscan_syn_only_ratio: float = 0.8

    synflood_syn_count: int = 40
    synflood_half_open_ratio: float = 0.7
    synflood_syn_synack_ratio: float = 4.0

    dos_pps_threshold: float = 120.0
    dos_bps_threshold: float = 120000.0
    dos_spike_multiplier: float = 3.5
    dos_icmp_count: int = 50
    dos_udp_count: int = 80

    dns_entropy_threshold: float = 3.6
    dns_query_len_threshold: int = 45
    dns_nxdomain_ratio: float = 0.4
    dns_tunnel_type_ratio: float = 0.35
    dns_burst_rate: int = 20

    # ML Fusion Thresholds
    if_anomaly_threshold: float = 0.62
    rf_confidence_threshold: float = 0.55

    # Capture Limits
    max_packets_per_session: int = 100000
    ws_packet_sample_limit: int = 50
    live_ws_flush_seconds: float = 0.4
    live_detect_interval_seconds: float = 2.0
    default_tshark_path: str = "tshark"
    auto_start_live: bool = False

    @field_validator("max_upload_mb")
    @classmethod
    def validate_upload_mb(cls, value: int) -> int:
        return max(1, min(value, 500))

    @property
    def cors_origin_list(self) -> List[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    def resolve_path(self, raw_path: str) -> Path:
        path = Path(raw_path)
        if path.is_absolute():
            return path
        return (BASE_DIR / path).resolve()

    @property
    def db_file(self) -> Path:
        path = self.resolve_path(self.database_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def duckdb_file(self) -> Path:
        path = self.resolve_path(self.duckdb_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def upload_path(self) -> Path:
        path = self.resolve_path(self.upload_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def sample_path(self) -> Path:
        path = self.resolve_path(self.sample_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def export_path(self) -> Path:
        path = self.resolve_path(self.export_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def live_capture_path(self) -> Path:
        path = self.resolve_path(self.live_capture_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def config_path(self) -> Path:
        path = self.resolve_path(self.config_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def lua_scripts_path(self) -> Path:
        path = self.resolve_path(self.lua_scripts_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def keys_path(self) -> Path:
        path = self.resolve_path(self.keys_dir)
        path.mkdir(parents=True, exist_ok=True)
        try:
            path.chmod(0o700)
        except OSError:
            pass
        return path

    @property
    def plugins_path(self) -> Path:
        path = self.resolve_path(self.plugins_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def artifacts_path(self) -> Path:
        path = self.resolve_path(self.ml_artifacts_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path


settings = Settings()
