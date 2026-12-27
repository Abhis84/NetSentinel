"""Tests for SQLite WAL schema and full PCAP-to-DB persistence."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from sqlalchemy import text

from backend.capture.pcap_analyzer import analyze_pcap_file
from backend.models import Alert, SuspiciousIP


def test_sqlite_wal_and_sample_pcap_persistence(temp_db_session):
    mode = temp_db_session.execute(text("PRAGMA journal_mode")).scalar()
    assert str(mode).lower() == "wal"

    tables = set(
        temp_db_session.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'")
        ).scalars().all()
    )
    expected = {"capture_sessions", "packets", "flows", "alerts", "suspicious_ips", "model_runs", "export_logs"}
    assert expected.issubset(tables)

    # Analyze mixed attack sample PCAP
    pcap = Path("data/samples/mixed_attack_lab.pcap")
    session, stats = analyze_pcap_file(temp_db_session, pcap, "mixed-test", "replay")
    assert session.status == "completed"
    assert stats["packets"] == session.packet_count
    assert session.packet_count > 1000

    alerts = temp_db_session.query(Alert).filter(Alert.session_id == session.id).all()
    types = Counter(a.alert_type for a in alerts)
    for expected_type in ("PortScan", "SYNFlood", "DoS", "DNSAnomaly"):
        assert types[expected_type] >= 1, f"Missing {expected_type} in {dict(types)}"

    ips = temp_db_session.query(SuspiciousIP).filter(SuspiciousIP.alert_count > 0).all()
    assert len(ips) >= 3
    assert all(0.0 <= ip.risk_score <= 100.0 for ip in ips)
    temp_db_session.close()


def test_dns_anomaly_pcap_no_false_portscan(temp_db_session):
    pcap = Path("data/samples/dns_anomalies.pcap")
    session, _ = analyze_pcap_file(temp_db_session, pcap, "dns-test", "replay")
    alerts = temp_db_session.query(Alert).filter(Alert.session_id == session.id).all()
    types = {a.alert_type for a in alerts}
    assert "DNSAnomaly" in types
    assert "PortScan" not in types
