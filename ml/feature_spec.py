"""Single source of truth for NetSentinel ML feature schema and helpers."""

from __future__ import annotations

import math
from collections import Counter
from typing import Iterable

CLASS_LABELS: list[str] = [
    "Normal",
    "PortScan",
    "SYNFlood",
    "DoS",
    "DNSAnomaly",
]

FEATURE_COLUMNS: list[str] = [
    "packet_count",
    "byte_count",
    "packet_rate",
    "byte_rate",
    "avg_pkt_size",
    "std_pkt_size",
    "min_pkt_size",
    "max_pkt_size",
    "iat_mean",
    "iat_std",
    "syn_count",
    "synack_count",
    "ack_count",
    "rst_count",
    "fin_count",
    "syn_ratio",
    "half_open_ratio",
    "syn_synack_ratio",
    "unique_dst_ports",
    "unique_dst_ips",
    "src_ip_entropy",
    "tcp_ratio",
    "udp_ratio",
    "icmp_ratio",
    "dns_ratio",
    "dns_query_count",
    "dns_avg_query_len",
    "dns_max_query_len",
    "dns_avg_subdomain_entropy",
    "dns_max_subdomain_entropy",
    "dns_nxdomain_ratio",
    "dns_unusual_type_ratio",
]

UNUSUAL_DNS_QTYPES = {"TXT", "NULL", "ANY", "10", "16", "255"}


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(round(entropy, 4))


def categorical_entropy(items: Iterable[str]) -> float:
    """Compute Shannon entropy (bits) of a categorical collection (e.g., source IPs)."""
    values = [x for x in items if x]
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return float(round(entropy, 4))


def extract_subdomain(query: str) -> str:
    """Extract the leftmost/subdomain portion of a DNS query name."""
    cleaned = (query or "").strip().strip(".").lower()
    if not cleaned:
        return ""
    parts = cleaned.split(".")
    if len(parts) <= 2:
        return parts[0]
    return "".join(parts[:-2])


def sanitize_feature_value(val: float | int | None) -> float:
    """Guarantee finite float values for ML scaler and classifiers."""
    if val is None:
        return 0.0
    try:
        f = float(val)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(f):
        return 0.0
    return f


def vectorize_features(feature_dict: dict[str, float], columns: list[str] | None = None) -> list[float]:
    """Convert feature dictionary into an ordered numeric vector."""
    cols = columns or FEATURE_COLUMNS
    return [sanitize_feature_value(feature_dict.get(col, 0.0)) for col in cols]


def zero_features() -> dict[str, float]:
    """Return a zero-initialized feature dict with exact schema keys."""
    return {col: 0.0 for col in FEATURE_COLUMNS}
