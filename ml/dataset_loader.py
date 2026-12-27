"""Dataset loader supporting synthetic bootstrap data and CIC-IDS2017 / UNSW-NB15 CSV imports."""

from __future__ import annotations

from pathlib import Path
from typing import Tuple

import numpy as np
import pandas as pd

from ml.feature_spec import FEATURE_COLUMNS, sanitize_feature_value


def _clip_nonneg(arr: np.ndarray, low: float = 0.0, high: float | None = None) -> np.ndarray:
    out = np.maximum(arr, low)
    if high is not None:
        out = np.minimum(out, high)
    return out


def generate_synthetic_dataset(samples_per_class: int = 500, seed: int = 42) -> Tuple[pd.DataFrame, pd.Series, pd.Series]:
    """Generate realistic, moderately overlapping synthetic flow features with group IDs to prevent leakage.

    Returns:
        X: DataFrame matching FEATURE_COLUMNS
        y: Series of class labels
        groups: Series of synthetic session group IDs for clean GroupShuffleSplit / stratified holdout
    """
    rng = np.random.default_rng(seed)
    rows: list[dict[str, float]] = []
    labels: list[str] = []
    groups: list[str] = []

    def add_row(label: str, group_id: str, feat: dict[str, float]) -> None:
        clean = {col: sanitize_feature_value(feat.get(col, 0.0)) for col in FEATURE_COLUMNS}
        rows.append(clean)
        labels.append(label)
        groups.append(group_id)

    n_groups = 10

    # 1. Normal traffic (mix of HTTP/TLS, normal DNS, occasional ICMP/UDP)
    for i in range(samples_per_class):
        gid = f"normal_sess_{i % n_groups}"
        mode = rng.choice(["web", "web", "dns", "icmp", "udp"], p=[0.42, 0.18, 0.22, 0.09, 0.09])
        pkt_n = float(rng.integers(2, 32))
        win = 5.0
        if mode == "web":
            avg_sz = float(rng.uniform(70, 520))
            std_sz = float(rng.uniform(15, 220))
            syn = float(rng.integers(0, 4))
            synack = float(rng.integers(0, 4))
            ack = float(max(0, pkt_n - syn - synack))
            rst = float(rng.choice([0, 0, 0, 1]))
            fin = float(rng.integers(0, 3))
            tcp_r, udp_r, icmp_r, dns_r = 1.0, 0.0, 0.0, 0.0
            dns_qc, dns_ql, dns_mql, dns_ent, dns_ment, dns_nxd, dns_ut = 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
        elif mode == "dns":
            pkt_n = float(rng.integers(2, 14))
            avg_sz = float(rng.uniform(68, 150))
            std_sz = float(rng.uniform(5, 35))
            syn = synack = ack = rst = fin = 0.0
            tcp_r, udp_r, icmp_r, dns_r = 0.0, 0.0, 0.0, 1.0
            dns_qc = float(max(1, pkt_n / 2))
            dns_ql = float(rng.uniform(12, 30))
            dns_mql = float(dns_ql + rng.uniform(0, 8))
            dns_ent = float(rng.uniform(1.8, 3.1))
            dns_ment = float(min(3.45, dns_ent + rng.uniform(0, 0.35)))
            dns_nxd = float(rng.choice([0.0, 0.0, 0.0, 0.15]))
            dns_ut = float(rng.choice([0.0, 0.0, 0.0, 0.1]))
        elif mode == "icmp":
            pkt_n = float(rng.integers(2, 16))
            avg_sz = float(rng.uniform(64, 128))
            std_sz = float(rng.uniform(0, 12))
            syn = synack = ack = rst = fin = 0.0
            tcp_r, udp_r, icmp_r, dns_r = 0.0, 0.0, 1.0, 0.0
            dns_qc = dns_ql = dns_mql = dns_ent = dns_ment = dns_nxd = dns_ut = 0.0
        else:
            pkt_n = float(rng.integers(2, 24))
            avg_sz = float(rng.uniform(80, 480))
            std_sz = float(rng.uniform(10, 150))
            syn = synack = ack = rst = fin = 0.0
            tcp_r, udp_r, icmp_r, dns_r = 0.0, 1.0, 0.0, 0.0
            dns_qc = dns_ql = dns_mql = dns_ent = dns_ment = dns_nxd = dns_ut = 0.0

        bytes_n = pkt_n * avg_sz
        syn_ratio = syn / max(pkt_n * tcp_r, 1.0) if tcp_r > 0 else 0.0
        half_open = max(syn - synack, 0.0) / max(syn, 1.0) if syn > 0 else 0.0
        syn_sa = syn / max(synack, 1.0) if syn > 0 else 0.0
        add_row("Normal", gid, {
            "packet_count": pkt_n,
            "byte_count": bytes_n,
            "packet_rate": pkt_n / win,
            "byte_rate": bytes_n / win,
            "avg_pkt_size": avg_sz,
            "std_pkt_size": std_sz,
            "min_pkt_size": max(42.0, avg_sz - std_sz * 0.8),
            "max_pkt_size": min(1514.0, avg_sz + std_sz * 1.1),
            "iat_mean": float(rng.uniform(0.08, 1.5)),
            "iat_std": float(rng.uniform(0.02, 0.8)),
            "syn_count": syn,
            "synack_count": synack,
            "ack_count": ack,
            "rst_count": rst,
            "fin_count": fin,
            "syn_ratio": min(1.0, syn_ratio),
            "half_open_ratio": min(1.0, half_open),
            "syn_synack_ratio": min(10.0, syn_sa),
            "unique_dst_ports": float(rng.integers(1, 5)),
            "unique_dst_ips": float(rng.integers(1, 4)),
            "src_ip_entropy": float(rng.uniform(0.0, 1.1)),
            "tcp_ratio": tcp_r,
            "udp_ratio": udp_r,
            "icmp_ratio": icmp_r,
            "dns_ratio": dns_r,
            "dns_query_count": dns_qc,
            "dns_avg_query_len": dns_ql,
            "dns_max_query_len": dns_mql,
            "dns_avg_subdomain_entropy": dns_ent,
            "dns_max_subdomain_entropy": dns_ment,
            "dns_nxdomain_ratio": dns_nxd,
            "dns_unusual_type_ratio": dns_ut,
        })

    # 2. PortScan (vertical & horizontal, stealth SYN-only)
    for i in range(samples_per_class):
        gid = f"scan_sess_{i % n_groups}"
        horiz = (i % 3 == 0)
        u_ports = float(rng.integers(1, 4) if horiz else rng.integers(10, 90))
        u_ips = float(rng.integers(7, 45) if horiz else rng.integers(1, 3))
        pkt_n = float(max(u_ports, u_ips) * rng.uniform(1.0, 2.2))
        avg_sz = float(rng.uniform(54, 74))
        syn = float(round(pkt_n * rng.uniform(0.65, 0.99)))
        synack = float(round(pkt_n * rng.uniform(0.0, 0.14)))
        rst = float(round(pkt_n * rng.uniform(0.0, 0.3)))
        ack = float(max(0, pkt_n - syn - synack - rst))
        bytes_n = pkt_n * avg_sz
        add_row("PortScan", gid, {
            "packet_count": pkt_n,
            "byte_count": bytes_n,
            "packet_rate": pkt_n / 5.0,
            "byte_rate": bytes_n / 5.0,
            "avg_pkt_size": avg_sz,
            "std_pkt_size": float(rng.uniform(0.0, 8.0)),
            "min_pkt_size": 54.0,
            "max_pkt_size": avg_sz + float(rng.uniform(0.0, 20.0)),
            "iat_mean": float(rng.uniform(0.01, 0.2)),
            "iat_std": float(rng.uniform(0.002, 0.08)),
            "syn_count": syn,
            "synack_count": synack,
            "ack_count": ack,
            "rst_count": rst,
            "fin_count": 0.0,
            "syn_ratio": syn / max(pkt_n, 1.0),
            "half_open_ratio": max(syn - synack, 0.0) / max(syn, 1.0),
            "syn_synack_ratio": min(200.0, syn / max(synack, 1.0)),
            "unique_dst_ports": u_ports,
            "unique_dst_ips": u_ips,
            "src_ip_entropy": float(rng.uniform(0.0, 0.5)),
            "tcp_ratio": 1.0,
            "udp_ratio": 0.0,
            "icmp_ratio": 0.0,
            "dns_ratio": 0.0,
        })

    # 3. SYNFlood (single-source or spoofed-source distributed SYN bursts)
    for i in range(samples_per_class):
        gid = f"synflood_sess_{i % n_groups}"
        syn = float(rng.integers(38, 420))
        synack = float(rng.integers(0, max(1, int(syn * 0.12))))
        pkt_n = syn + synack + float(rng.integers(0, 12))
        avg_sz = float(rng.uniform(54, 70))
        bytes_n = pkt_n * avg_sz
        distributed = (i % 2 == 0)
        add_row("SYNFlood", gid, {
            "packet_count": pkt_n,
            "byte_count": bytes_n,
            "packet_rate": pkt_n / 5.0,
            "byte_rate": bytes_n / 5.0,
            "avg_pkt_size": avg_sz,
            "std_pkt_size": float(rng.uniform(0.0, 6.0)),
            "min_pkt_size": 54.0,
            "max_pkt_size": avg_sz + 8.0,
            "iat_mean": float(rng.uniform(0.001, 0.05)),
            "iat_std": float(rng.uniform(0.0005, 0.03)),
            "syn_count": syn,
            "synack_count": synack,
            "ack_count": synack,
            "rst_count": float(rng.integers(0, 5)),
            "fin_count": 0.0,
            "syn_ratio": syn / max(pkt_n, 1.0),
            "half_open_ratio": max(syn - synack, 0.0) / max(syn, 1.0),
            "syn_synack_ratio": min(200.0, syn / max(synack, 1.0)),
            "unique_dst_ports": float(rng.integers(1, 3)),
            "unique_dst_ips": 1.0,
            "src_ip_entropy": float(rng.uniform(2.1, 5.2) if distributed else rng.uniform(0.0, 0.4)),
            "tcp_ratio": 1.0,
            "udp_ratio": 0.0,
            "icmp_ratio": 0.0,
            "dns_ratio": 0.0,
        })

    # 4. DoS (UDP flood / ICMP flood / high-volume spike)
    for i in range(samples_per_class):
        gid = f"dos_sess_{i % n_groups}"
        is_udp = (i % 2 == 0)
        pkt_n = float(rng.integers(70, 550))
        avg_sz = float(rng.uniform(450, 1420) if is_udp else rng.uniform(180, 950))
        bytes_n = pkt_n * avg_sz
        add_row("DoS", gid, {
            "packet_count": pkt_n,
            "byte_count": bytes_n,
            "packet_rate": pkt_n / 5.0,
            "byte_rate": bytes_n / 5.0,
            "avg_pkt_size": avg_sz,
            "std_pkt_size": float(rng.uniform(0.0, 85.0)),
            "min_pkt_size": max(64.0, avg_sz - 120.0),
            "max_pkt_size": min(1514.0, avg_sz + 120.0),
            "iat_mean": float(rng.uniform(0.001, 0.04)),
            "iat_std": float(rng.uniform(0.0002, 0.02)),
            "syn_count": 0.0,
            "synack_count": 0.0,
            "ack_count": 0.0,
            "rst_count": 0.0,
            "fin_count": 0.0,
            "syn_ratio": 0.0,
            "half_open_ratio": 0.0,
            "syn_synack_ratio": 0.0,
            "unique_dst_ports": float(rng.integers(1, 3)),
            "unique_dst_ips": 1.0,
            "src_ip_entropy": float(rng.uniform(0.0, 3.0)),
            "tcp_ratio": 0.0,
            "udp_ratio": 1.0 if is_udp else 0.0,
            "icmp_ratio": 0.0 if is_udp else 1.0,
            "dns_ratio": 0.0,
        })

    # 5. DNSAnomaly (DGA high entropy, tunneling length, TXT/NULL/ANY, NXDOMAIN bursts)
    for i in range(samples_per_class):
        gid = f"dns_sess_{i % n_groups}"
        qcount = float(rng.integers(8, 85))
        pkt_n = qcount * float(rng.uniform(1.2, 2.0))
        avg_sz = float(rng.uniform(100, 260))
        bytes_n = pkt_n * avg_sz
        avg_ent = float(rng.uniform(3.45, 4.75))
        max_ent = float(min(5.2, avg_ent + rng.uniform(0.1, 0.55)))
        avg_qlen = float(rng.uniform(36, 95))
        max_qlen = float(avg_qlen + rng.uniform(6, 40))
        add_row("DNSAnomaly", gid, {
            "packet_count": pkt_n,
            "byte_count": bytes_n,
            "packet_rate": pkt_n / 5.0,
            "byte_rate": bytes_n / 5.0,
            "avg_pkt_size": avg_sz,
            "std_pkt_size": float(rng.uniform(10, 55)),
            "min_pkt_size": 70.0,
            "max_pkt_size": min(512.0, avg_sz + 95.0),
            "iat_mean": float(rng.uniform(0.02, 0.25)),
            "iat_std": float(rng.uniform(0.005, 0.12)),
            "unique_dst_ports": 1.0,
            "unique_dst_ips": 1.0,
            "src_ip_entropy": float(rng.uniform(0.0, 0.6)),
            "dns_ratio": float(rng.uniform(0.75, 1.0)),
            "udp_ratio": float(rng.uniform(0.0, 0.25)),
            "dns_query_count": qcount,
            "dns_avg_query_len": avg_qlen,
            "dns_max_query_len": max_qlen,
            "dns_avg_subdomain_entropy": avg_ent,
            "dns_max_subdomain_entropy": max_ent,
            "dns_nxdomain_ratio": float(rng.uniform(0.25, 0.95)),
            "dns_unusual_type_ratio": float(rng.uniform(0.2, 0.9)),
        })

    X = pd.DataFrame(rows, columns=FEATURE_COLUMNS).astype(np.float64)
    y = pd.Series(labels, name="label")
    g = pd.Series(groups, name="group")
    return X, y, g


def _map_external_label(raw_label: str) -> str:
    val = str(raw_label or "").strip().lower()
    if any(k in val for k in ("benign", "normal", "0")):
        return "Normal"
    if any(k in val for k in ("portscan", "port scan", "recon", "scan", "probe")):
        return "PortScan"
    if any(k in val for k in ("syn", "synflood")):
        return "SYNFlood"
    if any(k in val for k in ("dos", "ddos", "flood", "hulk", "goldeneye", "slowloris")):
        return "DoS"
    if any(k in val for k in ("dns", "dga", "tunnel")):
        return "DNSAnomaly"
    return "DoS"


def load_external_csv(csv_path: str | Path) -> Tuple[pd.DataFrame, pd.Series, str]:
    """Load an external NetSentinel-format, CIC-IDS2017, or UNSW-NB15 CSV file into FEATURE_COLUMNS."""
    path = Path(csv_path)
    df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    cols_lower = {c.lower(): c for c in df.columns}

    # Case 1: Already matches NetSentinel schema
    if all(col in df.columns for col in FEATURE_COLUMNS) and ("label" in cols_lower or "attack_cat" in cols_lower):
        label_col = cols_lower.get("label") or cols_lower["attack_cat"]
        X = df[FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], 0.0).fillna(0.0)
        y = df[label_col].astype(str).map(_map_external_label)
        return X, y, f"external_csv:{path.name}"

    # Case 2: CIC-IDS2017 mapping
    if "flow packets/s" in cols_lower or "syn flag count" in cols_lower:
        label_col = cols_lower.get("label")
        if not label_col:
            raise ValueError("CIC-IDS2017 CSV missing 'Label' column.")
        out = pd.DataFrame(0.0, index=df.index, columns=FEATURE_COLUMNS)
        fwd_pkts = pd.to_numeric(df.get(cols_lower.get("total fwd packets", ""), 0), errors="coerce").fillna(0.0)
        bwd_pkts = pd.to_numeric(df.get(cols_lower.get("total backward packets", ""), 0), errors="coerce").fillna(0.0)
        out["packet_count"] = _clip_nonneg(fwd_pkts + bwd_pkts)
        fwd_bytes = pd.to_numeric(df.get(cols_lower.get("total length of fwd packets", ""), 0), errors="coerce").fillna(0.0)
        bwd_bytes = pd.to_numeric(df.get(cols_lower.get("total length of bwd packets", ""), 0), errors="coerce").fillna(0.0)
        out["byte_count"] = _clip_nonneg(fwd_bytes + bwd_bytes)
        out["packet_rate"] = pd.to_numeric(df.get(cols_lower.get("flow packets/s", ""), 0), errors="coerce").replace([np.inf, -np.inf], 0.0).fillna(0.0)
        out["byte_rate"] = pd.to_numeric(df.get(cols_lower.get("flow bytes/s", ""), 0), errors="coerce").replace([np.inf, -np.inf], 0.0).fillna(0.0)
        out["avg_pkt_size"] = pd.to_numeric(df.get(cols_lower.get("average packet size", ""), 0), errors="coerce").fillna(0.0)
        out["std_pkt_size"] = pd.to_numeric(df.get(cols_lower.get("packet length std", ""), 0), errors="coerce").fillna(0.0)
        out["min_pkt_size"] = pd.to_numeric(df.get(cols_lower.get("min packet length", ""), 0), errors="coerce").fillna(0.0)
        out["max_pkt_size"] = pd.to_numeric(df.get(cols_lower.get("max packet length", ""), 0), errors="coerce").fillna(0.0)
        out["iat_mean"] = pd.to_numeric(df.get(cols_lower.get("flow iat mean", ""), 0), errors="coerce").fillna(0.0) / 1e6
        out["iat_std"] = pd.to_numeric(df.get(cols_lower.get("flow iat std", ""), 0), errors="coerce").fillna(0.0) / 1e6
        out["syn_count"] = pd.to_numeric(df.get(cols_lower.get("syn flag count", ""), 0), errors="coerce").fillna(0.0)
        out["ack_count"] = pd.to_numeric(df.get(cols_lower.get("ack flag count", ""), 0), errors="coerce").fillna(0.0)
        out["rst_count"] = pd.to_numeric(df.get(cols_lower.get("rst flag count", ""), 0), errors="coerce").fillna(0.0)
        out["fin_count"] = pd.to_numeric(df.get(cols_lower.get("fin flag count", ""), 0), errors="coerce").fillna(0.0)
        out["syn_ratio"] = out["syn_count"] / np.maximum(out["packet_count"], 1.0)
        out["tcp_ratio"] = 1.0
        y = df[label_col].astype(str).map(_map_external_label)
        return out.replace([np.inf, -np.inf], 0.0).fillna(0.0), y, f"cic_ids2017:{path.name}"

    # Case 3: UNSW-NB15 mapping
    if "spkts" in cols_lower or "attack_cat" in cols_lower:
        label_col = cols_lower.get("attack_cat") or cols_lower.get("label")
        if not label_col:
            raise ValueError("UNSW-NB15 CSV missing 'attack_cat' or 'label' column.")
        out = pd.DataFrame(0.0, index=df.index, columns=FEATURE_COLUMNS)
        spkts = pd.to_numeric(df.get(cols_lower.get("spkts", ""), 0), errors="coerce").fillna(0.0)
        dpkts = pd.to_numeric(df.get(cols_lower.get("dpkts", ""), 0), errors="coerce").fillna(0.0)
        sbytes = pd.to_numeric(df.get(cols_lower.get("sbytes", ""), 0), errors="coerce").fillna(0.0)
        dbytes = pd.to_numeric(df.get(cols_lower.get("dbytes", ""), 0), errors="coerce").fillna(0.0)
        dur = np.maximum(pd.to_numeric(df.get(cols_lower.get("dur", ""), 1), errors="coerce").fillna(1.0), 0.001)
        out["packet_count"] = spkts + dpkts
        out["byte_count"] = sbytes + dbytes
        out["packet_rate"] = out["packet_count"] / dur
        out["byte_rate"] = out["byte_count"] / dur
        out["avg_pkt_size"] = out["byte_count"] / np.maximum(out["packet_count"], 1.0)
        out["iat_mean"] = pd.to_numeric(df.get(cols_lower.get("sinpkt", ""), 0), errors="coerce").fillna(0.0) / 1000.0
        proto_col = cols_lower.get("proto")
        if proto_col:
            proto_vals = df[proto_col].astype(str).str.lower()
            out["tcp_ratio"] = (proto_vals == "tcp").astype(float)
            out["udp_ratio"] = (proto_vals == "udp").astype(float)
            out["icmp_ratio"] = (proto_vals == "icmp").astype(float)
        y = df[label_col].astype(str).map(_map_external_label)
        return out.replace([np.inf, -np.inf], 0.0).fillna(0.0), y, f"unsw_nb15:{path.name}"

    raise ValueError(
        "Unrecognized CSV format. Supply NetSentinel feature columns, CIC-IDS2017, or UNSW-NB15 CSV."
    )
