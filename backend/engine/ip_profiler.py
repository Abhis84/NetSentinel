"""Per-IP risk profiling, scope classification, and allowlist/watchlist helpers."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.models import SuspiciousIP

SEVERITY_RISK_WEIGHT = {
    "Low": 8.0,
    "Medium": 16.0,
    "High": 26.0,
    "Critical": 38.0,
}


def classify_ip_scope(ip_str: str) -> str:
    """Classify an IP address as private, public, loopback, multicast, or reserved."""
    if not ip_str or "/" in ip_str or ip_str in ("MULTIPLE", "SPOOFED"):
        return "reserved"
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return "reserved"
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_reserved or ip.is_link_local or ip.is_unspecified:
        return "reserved"
    return "public"


def update_ip_stats(
    db: Session,
    ip_str: str,
    packet_count: int = 0,
    byte_count: int = 0,
    timestamp: datetime | None = None,
) -> SuspiciousIP | None:
    """Create or update traffic counters for an IP (skipping synthetic aggregate labels)."""
    if not ip_str or "/" in ip_str or ip_str in ("MULTIPLE", "0.0.0.0"):
        return None
    ts = timestamp or datetime.now(timezone.utc)
    record = db.get(SuspiciousIP, ip_str)
    if record is None:
        record = SuspiciousIP(
            ip=ip_str,
            ip_scope=classify_ip_scope(ip_str),
            risk_score=0.0,
            alert_count=0,
            total_packets=packet_count,
            total_bytes=byte_count,
            targeted_ports_json="[]",
            threat_types_json="{}",
            tag="none",
            analyst_notes="",
            first_seen=ts,
            last_seen=ts,
        )
        db.add(record)
    else:
        record.total_packets += packet_count
        record.total_bytes += byte_count
        if ts < _ensure_aware(record.first_seen):
            record.first_seen = ts
        if ts > _ensure_aware(record.last_seen):
            record.last_seen = ts
    return record


def record_ip_alert(
    db: Session,
    ip_str: str,
    severity: str,
    alert_type: str,
    targeted_ports: list[int] | None = None,
    composite_score: float = 0.5,
    timestamp: datetime | None = None,
) -> SuspiciousIP | None:
    """Bump an IP's risk profile when an alert attributes suspicious activity to it."""
    record = update_ip_stats(db, ip_str, packet_count=0, byte_count=0, timestamp=timestamp)
    if record is None:
        return None

    record.alert_count += 1

    try:
        ports = set(json.loads(record.targeted_ports_json or "[]"))
    except json.JSONDecodeError:
        ports = set()
    for p in targeted_ports or []:
        if p is not None and len(ports) < 60:
            ports.add(int(p))
    record.targeted_ports_json = json.dumps(sorted(ports))

    try:
        threats = json.loads(record.threat_types_json or "{}")
    except json.JSONDecodeError:
        threats = {}
    threats[alert_type] = int(threats.get(alert_type, 0)) + 1
    record.threat_types_json = json.dumps(threats)

    # Risk score curve bounded to [0, 100]; allowlisted IPs stay capped lower unless changed
    weight = SEVERITY_RISK_WEIGHT.get(severity, 12.0) * (0.7 + 0.5 * max(0.0, min(1.0, composite_score)))
    if record.tag == "allowlist":
        weight *= 0.25
    elif record.tag == "watchlist":
        weight *= 1.15
    new_score = record.risk_score + weight * (1.0 - record.risk_score / 115.0)
    record.risk_score = round(min(100.0, max(0.0, new_score)), 1)
    return record


def _ensure_aware(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt
