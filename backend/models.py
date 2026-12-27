"""SQLAlchemy ORM models for all 7 NetSentinel tables."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CaptureSession(Base):
    __tablename__ = "capture_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    source_type: Mapped[str] = mapped_column(String(20), nullable=False, index=True)  # live|upload|replay
    interface_or_file: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="running", index=True)
    speed_multiplier: Mapped[float | None] = mapped_column(Float, nullable=True)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    byte_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    pcap_path: Mapped[str | None] = mapped_column(String(512), nullable=True)

    packets: Mapped[list["Packet"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )
    flows: Mapped[list["Flow"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )
    alerts: Mapped[list["Alert"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )


class Packet(Base):
    __tablename__ = "packets"
    __table_args__ = (
        Index("ix_packets_session_ts", "session_id", "timestamp"),
        Index("ix_packets_session_proto", "session_id", "protocol"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    length: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tcp_flags: Mapped[str | None] = mapped_column(String(16), nullable=True)
    info: Mapped[str] = mapped_column(Text, nullable=False, default="")
    dns_query: Mapped[str | None] = mapped_column(String(512), nullable=True)
    dns_qtype: Mapped[str | None] = mapped_column(String(16), nullable=True)
    dns_rcode: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_flagged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)

    session: Mapped[CaptureSession] = relationship(back_populates="packets")


class Flow(Base):
    __tablename__ = "flows"
    __table_args__ = (
        Index("ix_flows_session_window", "session_id", "window_start"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(20), nullable=False)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    byte_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    features_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    rf_label: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rf_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    if_anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    rule_hits_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    session: Mapped[CaptureSession] = relationship(back_populates="flows")
    alerts: Mapped[list["Alert"]] = relationship(back_populates="flow")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_session_severity", "session_id", "severity"),
        Index("ix_alerts_status_ts", "status", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    flow_id: Mapped[int | None] = mapped_column(
        ForeignKey("flows.id", ondelete="SET NULL"), nullable=True
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    alert_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # Low|Medium|High|Critical
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detection_source: Mapped[str] = mapped_column(String(16), nullable=False)  # Rule|ML|Hybrid
    rf_prediction: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rf_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    if_anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    composite_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="New", index=True)
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    mitre_tactic: Mapped[str] = mapped_column(String(64), nullable=False, default="Discovery")
    mitre_technique_id: Mapped[str] = mapped_column(String(32), nullable=False, default="T1046")
    ja4: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ja4s: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    session: Mapped[CaptureSession] = relationship(back_populates="alerts")
    flow: Mapped[Flow | None] = relationship(back_populates="alerts")


class SuspiciousIP(Base):
    __tablename__ = "suspicious_ips"

    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    ip_scope: Mapped[str] = mapped_column(String(20), nullable=False, default="private")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    targeted_ports_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    threat_types_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    tag: Mapped[str] = mapped_column(String(20), nullable=False, default="none", index=True)  # none|allowlist|watchlist
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class ModelRun(Base):
    __tablename__ = "model_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    dataset_source: Mapped[str] = mapped_column(String(128), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    train_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    test_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rf_accuracy: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    rf_precision_macro: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    rf_recall_macro: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    rf_f1_macro: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    per_class_metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    confusion_matrix_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    feature_importances_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    if_contamination: Mapped[float] = mapped_column(Float, nullable=False, default=0.08)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class ExportLog(Base):
    __tablename__ = "export_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int | None] = mapped_column(
        ForeignKey("capture_sessions.id", ondelete="SET NULL"), nullable=True
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False)  # csv|json|pdf|html
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    filters_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class PacketBookmark(Base):
    __tablename__ = "packet_bookmarks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    frame_number: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(80), nullable=False, default="Note")
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    color: Mapped[str] = mapped_column(String(24), nullable=False, default="amber")
    emoji: Mapped[str | None] = mapped_column(String(16), nullable=True)
    url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SavedFilter(Base):
    __tablename__ = "saved_filters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    expression: Mapped[str] = mapped_column(Text, nullable=False)
    is_macro: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DecryptionKey(Base):
    __tablename__ = "decryption_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    pin_to_profile: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    protocol: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # tls|wlan|ipsec|isakmp|kerberos|snmpv3
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_type: Mapped[str] = mapped_column(String(48), nullable=False)  # keylog_file|wpa-pwd|wpa-psk|wep|esp_sa|keytab|usm
    key_value: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    auto_clear_on_session_end: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ConfigProfile(Base):
    __tablename__ = "config_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    parent_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    settings_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auto_switch_rule: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class UATEntry(Base):
    __tablename__ = "uat_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    table_name: Mapped[str] = mapped_column(String(80), nullable=False, index=True)  # decode_as|esp_sa|wlan_keys|custom
    key: Mapped[str] = mapped_column(String(120), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    comment: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class LuaScript(Base):
    __tablename__ = "lua_scripts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    file_name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class NetworkAsset(Base):
    """Passively discovered LAN asset inventory (ARP, DHCP, mDNS, SSDP + MAC OUI vendor)."""
    __tablename__ = "network_assets"

    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    mac: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    vendor: Mapped[str] = mapped_column(String(120), nullable=False, default="Unknown")
    hostname: Mapped[str | None] = mapped_column(String(200), nullable=True)
    discovery_source: Mapped[str] = mapped_column(String(32), nullable=False, default="ARP")
    is_new: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    tag: Mapped[str] = mapped_column(String(24), nullable=False, default="unverified")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class MLFeedbackSample(Base):
    """Active-learning feedback queue populated from analyst-triaged alerts."""
    __tablename__ = "ml_feedback_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True)
    flow_id: Mapped[int | None] = mapped_column(ForeignKey("flows.id", ondelete="SET NULL"), nullable=True)
    verdict: Mapped[str] = mapped_column(String(24), nullable=False)  # True Positive | False Positive
    corrected_class: Mapped[str] = mapped_column(String(32), nullable=False, default="Normal")
    features_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    used_in_training: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PcapAnalysis(Base):
    """Persisted forensic & traffic-health report summary for a capture session (no raw packet bloat)."""
    __tablename__ = "pcap_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("capture_sessions.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_format: Mapped[str] = mapped_column(String(32), nullable=False, default="pcap")
    report_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
