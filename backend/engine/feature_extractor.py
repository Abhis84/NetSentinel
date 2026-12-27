"""Sliding-window bidirectional flow aggregation and feature engineering."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

import numpy as np

from backend.capture.packet_parser import NormalizedPacket
from ml.feature_spec import (
    UNUSUAL_DNS_QTYPES,
    categorical_entropy,
    extract_subdomain,
    sanitize_feature_value,
    shannon_entropy,
)


@dataclass(slots=True)
class FlowRecord:
    window_start: datetime
    window_end: datetime
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    packet_count: int
    byte_count: int
    duration_ms: float
    features: dict[str, float]
    packet_indices: list[int] = field(default_factory=list)
    targeted_ports: list[int] = field(default_factory=list)
    src_ips_in_flow: list[str] = field(default_factory=list)
    is_aggregate: bool = False


def _flag_has(flags: str | None, char: str) -> bool:
    return bool(flags) and char in flags


def _compute_features(
    packets: list[NormalizedPacket],
    window_seconds: float,
    unique_dst_ports: int,
    unique_dst_ips: int,
    src_ip_entropy: float,
) -> dict[str, float]:
    n = len(packets)
    if n == 0:
        return {}

    sizes = np.array([p.length for p in packets], dtype=np.float64)
    byte_count = float(sizes.sum())

    ts_list = sorted(p.timestamp.timestamp() for p in packets)
    span = max(ts_list[-1] - ts_list[0], 0.001)
    effective_window = max(float(window_seconds), span, 1.0)

    if len(ts_list) >= 2:
        iats = np.diff(np.array(ts_list, dtype=np.float64))
        iat_mean = float(np.mean(iats))
        iat_std = float(np.std(iats))
    else:
        iat_mean = effective_window
        iat_std = 0.0

    syn_count = 0
    synack_count = 0
    ack_count = 0
    rst_count = 0
    fin_count = 0

    tcp_count = 0
    udp_count = 0
    icmp_count = 0
    dns_count = 0

    dns_query_lens: list[int] = []
    dns_entropies: list[float] = []
    dns_nxdomain_count = 0
    dns_unusual_count = 0
    dns_resp_count = 0

    for p in packets:
        proto = p.protocol
        if proto in ("TCP", "HTTP", "TLS"):
            tcp_count += 1
        elif proto == "UDP":
            udp_count += 1
        elif proto == "ICMP":
            icmp_count += 1
        elif proto == "DNS":
            dns_count += 1
            if p.dns_query:
                qlen = len(p.dns_query)
                dns_query_lens.append(qlen)
                sub = extract_subdomain(p.dns_query)
                dns_entropies.append(shannon_entropy(sub))
            if p.dns_qtype and p.dns_qtype.upper() in UNUSUAL_DNS_QTYPES:
                dns_unusual_count += 1
            if p.dns_rcode is not None:
                dns_resp_count += 1
                if p.dns_rcode == 3:
                    dns_nxdomain_count += 1

        if p.tcp_flags:
            has_s = _flag_has(p.tcp_flags, "S")
            has_a = _flag_has(p.tcp_flags, "A")
            if has_s and has_a:
                synack_count += 1
            elif has_s:
                syn_count += 1
            if has_a:
                ack_count += 1
            if _flag_has(p.tcp_flags, "R"):
                rst_count += 1
            if _flag_has(p.tcp_flags, "F"):
                fin_count += 1

    syn_total = syn_count + synack_count
    syn_ratio = syn_count / max(tcp_count, 1)
    half_open_ratio = max(syn_count - synack_count, 0) / max(syn_count, 1) if syn_count > 0 else 0.0
    syn_synack_ratio = syn_count / max(synack_count, 1) if syn_count > 0 else 0.0
    if syn_total == 0:
        syn_synack_ratio = 0.0

    dns_query_count = len(dns_query_lens)
    dns_avg_qlen = float(np.mean(dns_query_lens)) if dns_query_lens else 0.0
    dns_max_qlen = float(np.max(dns_query_lens)) if dns_query_lens else 0.0
    dns_avg_ent = float(np.mean(dns_entropies)) if dns_entropies else 0.0
    dns_max_ent = float(np.max(dns_entropies)) if dns_entropies else 0.0
    dns_nxdomain_ratio = dns_nxdomain_count / max(dns_resp_count, 1) if dns_resp_count > 0 else 0.0
    dns_unusual_ratio = dns_unusual_count / max(dns_count, 1) if dns_count > 0 else 0.0

    raw = {
        "packet_count": float(n),
        "byte_count": byte_count,
        "packet_rate": float(n) / effective_window,
        "byte_rate": byte_count / effective_window,
        "avg_pkt_size": float(np.mean(sizes)),
        "std_pkt_size": float(np.std(sizes)),
        "min_pkt_size": float(np.min(sizes)),
        "max_pkt_size": float(np.max(sizes)),
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "syn_count": float(syn_count),
        "synack_count": float(synack_count),
        "ack_count": float(ack_count),
        "rst_count": float(rst_count),
        "fin_count": float(fin_count),
        "syn_ratio": syn_ratio,
        "half_open_ratio": half_open_ratio,
        "syn_synack_ratio": min(syn_synack_ratio, 200.0),
        "unique_dst_ports": float(unique_dst_ports),
        "unique_dst_ips": float(unique_dst_ips),
        "src_ip_entropy": src_ip_entropy,
        "tcp_ratio": tcp_count / n,
        "udp_ratio": udp_count / n,
        "icmp_ratio": icmp_count / n,
        "dns_ratio": dns_count / n,
        "dns_query_count": float(dns_query_count),
        "dns_avg_query_len": dns_avg_qlen,
        "dns_max_query_len": dns_max_qlen,
        "dns_avg_subdomain_entropy": dns_avg_ent,
        "dns_max_subdomain_entropy": dns_max_ent,
        "dns_nxdomain_ratio": dns_nxdomain_ratio,
        "dns_unusual_type_ratio": dns_unusual_ratio,
    }
    return {k: round(sanitize_feature_value(v), 4) for k, v in raw.items()}


def extract_flows_from_window(
    indexed_packets: Iterable[tuple[int, NormalizedPacket]],
    window_start: datetime,
    window_end: datetime,
    window_seconds: float = 5.0,
) -> list[FlowRecord]:
    """Extract directional flow records plus target-level flood aggregates from a single window."""
    items = list(indexed_packets)
    if not items:
        return []

    # Per-source fan-out stats for PortScan detection (vertical & horizontal)
    src_dst_ports: dict[str, set[int]] = defaultdict(set)
    src_dst_ips: dict[str, set[str]] = defaultdict(set)
    src_packets: dict[str, list[tuple[int, NormalizedPacket]]] = defaultdict(list)

    # Per-destination stats for spoofed-source SYN flood / DoS detection
    dst_packets: dict[str, list[tuple[int, NormalizedPacket]]] = defaultdict(list)
    dst_src_ips: dict[str, list[str]] = defaultdict(list)

    # Primary flow grouping: (src_ip, dst_ip, coarse_proto)
    grouped: dict[tuple[str, str, str], list[tuple[int, NormalizedPacket]]] = defaultdict(list)

    for idx, pkt in items:
        if pkt.protocol == "ARP":
            continue
        # Ignore ephemeral reply ports from DNS/HTTP/TLS servers when counting scan fan-out
        is_server_reply = (
            (pkt.protocol == "DNS" and pkt.src_port == 53)
            or (pkt.src_port in (80, 443, 8080) and bool(pkt.tcp_flags) and "A" in (pkt.tcp_flags or ""))
        )
        if pkt.dst_port is not None and not is_server_reply:
            src_dst_ports[pkt.src_ip].add(pkt.dst_port)
        if not is_server_reply:
            src_dst_ips[pkt.src_ip].add(pkt.dst_ip)
        src_packets[pkt.src_ip].append((idx, pkt))
        dst_packets[pkt.dst_ip].append((idx, pkt))
        dst_src_ips[pkt.dst_ip].append(pkt.src_ip)

        coarse = "TCP" if pkt.protocol in ("TCP", "HTTP", "TLS") else pkt.protocol
        grouped[(pkt.src_ip, pkt.dst_ip, coarse)].append((idx, pkt))

    flows: list[FlowRecord] = []
    emitted_src_scans: set[str] = set()

    # Detect multi-host horizontal sweeps per source IP (emit a source-aggregated flow if fan-out >= 4 hosts)
    for src_ip, pkt_tuples in src_packets.items():
        u_ips = len(src_dst_ips[src_ip])
        u_ports = len(src_dst_ports[src_ip])
        if u_ips >= 4:
            pkts = [p for _, p in pkt_tuples]
            idxs = [i for i, _ in pkt_tuples]
            ts_list = [p.timestamp.timestamp() for p in pkts]
            dur_ms = max((max(ts_list) - min(ts_list)) * 1000.0, 0.0)
            ports_list = sorted(src_dst_ports[src_ip])[:30]
            top_proto = max(
                defaultdict(int, ((p.protocol, 1) for p in pkts)).items(),
                key=lambda kv: kv[1],
            )[0]
            feats = _compute_features(
                pkts,
                window_seconds=window_seconds,
                unique_dst_ports=u_ports,
                unique_dst_ips=u_ips,
                src_ip_entropy=0.0,
            )
            flows.append(
                FlowRecord(
                    window_start=window_start,
                    window_end=window_end,
                    src_ip=src_ip,
                    dst_ip="MULTIPLE",
                    src_port=pkts[0].src_port,
                    dst_port=pkts[0].dst_port if u_ports == 1 else None,
                    protocol=top_proto,
                    packet_count=len(pkts),
                    byte_count=sum(p.length for p in pkts),
                    duration_ms=round(dur_ms, 2),
                    features=feats,
                    packet_indices=idxs,
                    targeted_ports=ports_list,
                    src_ips_in_flow=[src_ip],
                    is_aggregate=True,
                )
            )
            emitted_src_scans.add(src_ip)

    # Normal directional flows (skip duplicating pure horizontal sweep singles if already aggregated)
    for (src_ip, dst_ip, coarse_proto), pkt_tuples in grouped.items():
        if src_ip in emitted_src_scans and len(pkt_tuples) <= 3:
            continue
        pkts = [p for _, p in pkt_tuples]
        idxs = [i for i, _ in pkt_tuples]
        ts_list = [p.timestamp.timestamp() for p in pkts]
        dur_ms = max((max(ts_list) - min(ts_list)) * 1000.0, 0.0)
        ports_set = {p.dst_port for p in pkts if p.dst_port is not None}
        all_dst_ports = len(src_dst_ports[src_ip]) if src_ip not in emitted_src_scans else len(ports_set)
        all_dst_ips = len(src_dst_ips[src_ip])
        dst_ent = categorical_entropy(dst_src_ips[dst_ip]) if len(set(dst_src_ips[dst_ip])) > 1 else 0.0

        # Choose most descriptive protocol in the group
        proto_counts: dict[str, int] = defaultdict(int)
        for p in pkts:
            proto_counts[p.protocol] += 1
        dominant_proto = max(proto_counts.items(), key=lambda kv: kv[1])[0]

        feats = _compute_features(
            pkts,
            window_seconds=window_seconds,
            unique_dst_ports=all_dst_ports,
            unique_dst_ips=all_dst_ips,
            src_ip_entropy=dst_ent,
        )
        flows.append(
            FlowRecord(
                window_start=window_start,
                window_end=window_end,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=pkts[0].src_port if len(pkts) == 1 else None,
                dst_port=next(iter(ports_set)) if len(ports_set) == 1 else None,
                protocol=dominant_proto,
                packet_count=len(pkts),
                byte_count=sum(p.length for p in pkts),
                duration_ms=round(dur_ms, 2),
                features=feats,
                packet_indices=idxs,
                targeted_ports=sorted(ports_set)[:30],
                src_ips_in_flow=[src_ip],
                is_aggregate=False,
            )
        )

    # Destination-level aggregate flow for distributed/spoofed SYN floods or DoS bursts
    for dst_ip, pkt_tuples in dst_packets.items():
        distinct_srcs = set(dst_src_ips[dst_ip])
        if len(distinct_srcs) >= 4 and len(pkt_tuples) >= 25:
            pkts = [p for _, p in pkt_tuples]
            syn_only = sum(1 for p in pkts if _flag_has(p.tcp_flags, "S") and not _flag_has(p.tcp_flags, "A"))
            udp_n = sum(1 for p in pkts if p.protocol == "UDP")
            icmp_n = sum(1 for p in pkts if p.protocol == "ICMP")
            if syn_only >= 20 or udp_n >= 40 or icmp_n >= 30 or len(pkts) >= 80:
                idxs = [i for i, _ in pkt_tuples]
                ts_list = [p.timestamp.timestamp() for p in pkts]
                dur_ms = max((max(ts_list) - min(ts_list)) * 1000.0, 0.0)
                src_ent = categorical_entropy(dst_src_ips[dst_ip])
                ports_set = {p.dst_port for p in pkts if p.dst_port is not None}
                # Pick dominant protocol
                proto_counts = defaultdict(int)
                for p in pkts:
                    proto_counts[p.protocol] += 1
                dom_proto = max(proto_counts.items(), key=lambda kv: kv[1])[0]
                feats = _compute_features(
                    pkts,
                    window_seconds=window_seconds,
                    unique_dst_ports=len(ports_set),
                    unique_dst_ips=1,
                    src_ip_entropy=src_ent,
                )
                # Representative top source IP or DISTRIBUTED label
                src_counts: dict[str, int] = defaultdict(int)
                for s in dst_src_ips[dst_ip]:
                    src_counts[s] += 1
                top_src = max(src_counts.items(), key=lambda kv: kv[1])[0]
                label_src = top_src if src_counts[top_src] > len(pkts) * 0.6 else f"SPOOFED/{len(distinct_srcs)}-srcs"
                flows.append(
                    FlowRecord(
                        window_start=window_start,
                        window_end=window_end,
                        src_ip=label_src,
                        dst_ip=dst_ip,
                        src_port=None,
                        dst_port=next(iter(ports_set)) if len(ports_set) == 1 else None,
                        protocol=dom_proto,
                        packet_count=len(pkts),
                        byte_count=sum(p.length for p in pkts),
                        duration_ms=round(dur_ms, 2),
                        features=feats,
                        packet_indices=idxs,
                        targeted_ports=sorted(ports_set)[:30],
                        src_ips_in_flow=sorted(distinct_srcs)[:50],
                        is_aggregate=True,
                    )
                )

    return flows


def bucket_packets_by_window(
    packets: list[NormalizedPacket],
    window_seconds: int = 5,
) -> list[tuple[datetime, datetime, list[tuple[int, NormalizedPacket]]]]:
    """Group a list of packets into chronological tumbling windows."""
    if not packets:
        return []
    win_sec = max(int(window_seconds), 1)
    buckets: dict[int, list[tuple[int, NormalizedPacket]]] = defaultdict(list)
    for idx, pkt in enumerate(packets):
        ts = pkt.timestamp.timestamp()
        bucket_id = int(ts // win_sec)
        buckets[bucket_id].append((idx, pkt))

    result: list[tuple[datetime, datetime, list[tuple[int, NormalizedPacket]]]] = []
    for bucket_id in sorted(buckets.keys()):
        w_start = datetime.fromtimestamp(bucket_id * win_sec, tz=timezone.utc)
        w_end = w_start + timedelta(seconds=win_sec)
        result.append((w_start, w_end, buckets[bucket_id]))
    return result
