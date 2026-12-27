"""Unit tests for feature extraction, entropy, and windowing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.capture.packet_parser import NormalizedPacket
from backend.engine.feature_extractor import bucket_packets_by_window, extract_flows_from_window
from ml.feature_spec import FEATURE_COLUMNS, extract_subdomain, shannon_entropy


def test_shannon_entropy_distinguishes_dga_from_normal():
    low = shannon_entropy(extract_subdomain("docs.internal.local"))
    high = shannon_entropy(extract_subdomain("x8k2m9q7z4b1v6p3n5w0.tunnel-sim.local"))
    assert high > low
    assert high >= 3.6


def test_vertical_scan_feature_extraction_ignores_dns_server_replies():
    base = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
    pkts = []
    # DNS server replies to 20 random ephemeral ports should NOT look like a port scan
    for i in range(20):
        pkts.append(
            NormalizedPacket(
                timestamp=base + timedelta(milliseconds=i * 100),
                src_ip="10.10.0.53",
                dst_ip="192.168.10.88",
                src_port=53,
                dst_port=40000 + i,
                protocol="DNS",
                length=140,
                dns_query="a1b2c3d4e5f6g7h8i9j0.tunnel-sim.local",
                dns_qtype="TXT",
                dns_rcode=3,
            )
        )
    flows = extract_flows_from_window(list(enumerate(pkts)), base, base + timedelta(seconds=5), 5.0)
    assert len(flows) == 1
    f = flows[0].features
    assert set(f.keys()) == set(FEATURE_COLUMNS)
    assert f["unique_dst_ports"] == 0.0
    assert f["dns_nxdomain_ratio"] == 1.0
    assert f["dns_unusual_type_ratio"] == 1.0
    assert f["dns_max_subdomain_entropy"] >= 3.5


def test_bucket_packets_by_window_groups_chronologically():
    base = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
    pkts = [
        NormalizedPacket(base + timedelta(seconds=1), "10.0.0.1", "10.0.0.2", 1234, 80, "HTTP", 100),
        NormalizedPacket(base + timedelta(seconds=8), "10.0.0.1", "10.0.0.2", 1234, 80, "HTTP", 100),
    ]
    buckets = bucket_packets_by_window(pkts, window_seconds=5)
    assert len(buckets) == 2


def test_tshark_fields_line_parser():
    from backend.capture.packet_parser import TSHARK_FIELD_SEPARATOR, normalize_tshark_tcp_flags, parse_tshark_fields_line

    assert normalize_tshark_tcp_flags("·······A··S·") == "SA"
    assert normalize_tshark_tcp_flags("··········S·") == "S"
    assert normalize_tshark_tcp_flags("·······A·R··") == "RA"

    sep = TSHARK_FIELD_SEPARATOR
    # Simulated SYN packet line matching TSHARK_FIELDS order
    line = sep.join([
        "1766800001.125",  # frame.time_epoch
        "66",              # frame.len
        "192.168.1.8",     # ip.src
        "",                # ipv6.src
        "10.10.0.10",      # ip.dst
        "",                # ipv6.dst
        "",                # arp.src
        "",                # arp.dst
        "54321",           # tcp.srcport
        "443",             # tcp.dstport
        "··········S·",    # tcp.flags.str
        "",                # udp.srcport
        "",                # udp.dstport
        "",                # icmp.type
        "TCP",             # _ws.col.Protocol
        "54321 → 443 [SYN]",
        "",                # dns.qry.name
        "",                # dns.qry.type
        "",                # dns.flags.rcode
    ])
    pkt = parse_tshark_fields_line(line)
    assert pkt is not None
    assert pkt.src_ip == "192.168.1.8"
    assert pkt.dst_ip == "10.10.0.10"
    assert pkt.dst_port == 443
    assert pkt.protocol == "TLS"
    assert pkt.tcp_flags == "S"
    assert pkt.length == 66
