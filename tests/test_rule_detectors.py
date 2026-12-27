"""Unit tests for configurable heuristic/rule detectors."""

from __future__ import annotations

from datetime import datetime, timezone

from backend.engine.feature_extractor import FlowRecord
from backend.engine.rule_detectors import RuleDetectorEngine
from ml.feature_spec import zero_features


def _make_flow(features: dict[str, float], src="10.0.0.45", dst="192.168.10.50", is_aggregate=False) -> FlowRecord:
    base = zero_features()
    base.update(features)
    now = datetime.now(timezone.utc)
    return FlowRecord(
        window_start=now,
        window_end=now,
        src_ip=src,
        dst_ip=dst,
        src_port=None,
        dst_port=None,
        protocol="TCP",
        packet_count=int(base["packet_count"]),
        byte_count=int(base["byte_count"]),
        duration_ms=1000.0,
        features=base,
        is_aggregate=is_aggregate,
    )


def test_detects_vertical_port_scan():
    eng = RuleDetectorEngine()
    hits = eng.evaluate(_make_flow({"packet_count": 25, "unique_dst_ports": 25, "syn_count": 24, "syn_ratio": 0.96}))
    assert any(h.alert_type == "PortScan" for h in hits)


def test_detects_syn_flood():
    eng = RuleDetectorEngine()
    hits = eng.evaluate(
        _make_flow({
            "packet_count": 120,
            "syn_count": 115,
            "synack_count": 2,
            "half_open_ratio": 0.98,
            "syn_synack_ratio": 57.5,
            "unique_dst_ports": 1,
            "src_ip_entropy": 3.5,
        })
    )
    assert any(h.alert_type == "SYNFlood" for h in hits)


def test_detects_dos_udp_spike():
    eng = RuleDetectorEngine()
    hits = eng.evaluate(
        _make_flow({
            "packet_count": 180,
            "byte_count": 190000,
            "packet_rate": 180.0,
            "byte_rate": 190000.0,
            "udp_ratio": 1.0,
        })
    )
    assert any(h.alert_type == "DoS" for h in hits)


def test_detects_dns_anomaly():
    eng = RuleDetectorEngine()
    hits = eng.evaluate(
        _make_flow({
            "packet_count": 30,
            "dns_ratio": 1.0,
            "dns_query_count": 24,
            "dns_max_subdomain_entropy": 4.3,
            "dns_max_query_len": 68,
            "dns_nxdomain_ratio": 0.65,
            "dns_unusual_type_ratio": 0.5,
        })
    )
    assert any(h.alert_type == "DNSAnomaly" for h in hits)


def test_benign_flow_triggers_no_rules():
    eng = RuleDetectorEngine()
    hits = eng.evaluate(
        _make_flow({
            "packet_count": 8,
            "byte_count": 1800,
            "packet_rate": 1.6,
            "byte_rate": 360.0,
            "tcp_ratio": 1.0,
            "unique_dst_ports": 1,
            "unique_dst_ips": 1,
            "syn_count": 1,
            "synack_count": 1,
        })
    )
    assert hits == []
