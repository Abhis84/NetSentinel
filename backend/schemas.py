"""Pydantic v2 request and response schemas for NetSentinel API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class DecryptionConfig(BaseModel):
    """Per-session TLS/QUIC decryption policy (disabled / metadata-only by default)."""
    enabled: bool = False
    keylog_path: str | None = None
    redact_sensitive_headers: bool = True
    auto_clear_on_session_end: bool = True


class CaptureStartRequest(BaseModel):
    interface: str | None = Field(default=None, max_length=128)
    interfaces: list[str] | None = Field(default=None)
    filters: dict[str, str] | None = Field(default=None)
    session_name: str | None = Field(default=None, max_length=200)
    bpf_filter: str | None = Field(default=None, max_length=256)
    compress: bool | None = Field(default=None)
    ring_filesize_kb: int | None = Field(default=None, ge=100, le=1048576)
    ring_files: int | None = Field(default=None, ge=2, le=100)
    decryption: DecryptionConfig = Field(default_factory=DecryptionConfig)


class ReplayStartRequest(BaseModel):
    file_name: str = Field(..., min_length=1, max_length=255)
    source: Literal["sample", "upload"] = "sample"
    speed: float = Field(default=5.0, ge=0.5, le=20.0)
    session_name: str | None = Field(default=None, max_length=200)


class AlertPatchRequest(BaseModel):
    status: Literal["New", "Investigating", "Resolved", "False Positive"] | None = None
    analyst_notes: str | None = Field(default=None, max_length=4000)


class IPPatchRequest(BaseModel):
    tag: Literal["none", "allowlist", "watchlist"] | None = None
    analyst_notes: str | None = Field(default=None, max_length=4000)


class RetrainRequest(BaseModel):
    samples_per_class: int = Field(default=500, ge=100, le=5000)
    if_contamination: float = Field(default=0.08, ge=0.01, le=0.35)


class SessionOut(BaseModel):
    id: int
    name: str
    source_type: str
    interface_or_file: str
    status: str
    speed_multiplier: float | None = None
    packet_count: int
    byte_count: int
    flow_count: int
    alert_count: int
    started_at: datetime
    ended_at: datetime | None = None
    error_message: str | None = None


class AlertOut(BaseModel):
    id: int
    session_id: int
    flow_id: int | None = None
    timestamp: datetime
    alert_type: str
    severity: str
    src_ip: str
    dst_ip: str | None = None
    dst_port: int | None = None
    detection_source: str
    rf_prediction: str | None = None
    rf_confidence: float | None = None
    if_anomaly_score: float | None = None
    composite_score: float
    title: str
    explanation: str
    evidence: dict[str, Any]
    status: str
    analyst_notes: str
    count: int = 1
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    mitre_tactic: str = "Discovery"
    mitre_technique_id: str = "T1046"
    ja4: str | None = None
    ja4s: str | None = None
    updated_at: datetime


class SuspiciousIPOut(BaseModel):
    ip: str
    ip_scope: str
    risk_score: float
    alert_count: int
    total_packets: int
    total_bytes: int
    targeted_ports: list[int]
    threat_types: dict[str, int]
    tag: str
    analyst_notes: str
    first_seen: datetime
    last_seen: datetime
