"""Modern NDR detection helpers: JA4/JA4S TLS fingerprinting, C2 Beaconing, Lateral Movement & MITRE ATT&CK."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

import numpy as np

# MITRE ATT&CK mapping for every NetSentinel alert type
MITRE_ATTACK_MAP: dict[str, dict[str, str]] = {
    "PortScan": {"tactic": "Discovery", "technique_id": "T1046", "technique": "Network Service Discovery"},
    "SYNFlood": {"tactic": "Impact", "technique_id": "T1498.001", "technique": "Direct Network Flood"},
    "DoS": {"tactic": "Impact", "technique_id": "T1498", "technique": "Network Denial of Service"},
    "DNSAnomaly": {"tactic": "Command and Control", "technique_id": "T1071.004", "technique": "Application Layer Protocol: DNS"},
    "C2Beaconing": {"tactic": "Command and Control", "technique_id": "T1071", "technique": "Application Layer Protocol"},
    "LateralMovement": {"tactic": "Lateral Movement", "technique_id": "T1021", "technique": "Remote Services (SMB/RDP/WinRM)"},
    "BruteForce": {"tactic": "Credential Access", "technique_id": "T1110", "technique": "Brute Force"},
    "ARPSpoofing": {"tactic": "Credential Access", "technique_id": "T1557.002", "technique": "ARP Cache Poisoning"},
    "Exfiltration": {"tactic": "Exfiltration", "technique_id": "T1041", "technique": "Exfiltration Over C2 Channel"},
    "AnomalousTraffic": {"tactic": "Discovery", "technique_id": "T1046", "technique": "Network Service Discovery"},
}

LATERAL_PORTS = {445, 3389, 5985, 5986}
BRUTE_FORCE_PORTS = {22, 3389, 21, 23}


def get_mitre_mapping(alert_type: str) -> dict[str, str]:
    return MITRE_ATTACK_MAP.get(alert_type, {"tactic": "Discovery", "technique_id": "T1046", "technique": "Network Service Discovery"})


def _sha256_12(items: list[str]) -> str:
    if not items:
        return "000000000000"
    joined = ",".join(items).encode("utf-8")
    return hashlib.sha256(joined).hexdigest()[:12]


def _tls_ver_code(version: str | int | None) -> str:
    raw = str(version or "").lower()
    if "1.3" in raw or raw in ("0x0304", "772"):
        return "13"
    if "1.2" in raw or raw in ("0x0303", "771"):
        return "12"
    if "1.1" in raw or raw in ("0x0302", "770"):
        return "11"
    if "1.0" in raw or raw in ("0x0301", "769"):
        return "10"
    return "00"


def compute_ja4_client(
    proto: str = "t",
    tls_version: str | int = "1.3",
    has_sni: bool = True,
    ciphers: list[int] | None = None,
    extensions: list[int] | None = None,
    alpn: str = "h2",
) -> str:
    """Compute a JA4 TLS client fingerprint without decrypting payloads (FoxIO format: a_b_c)."""
    p = "q" if proto.lower().startswith("q") or proto.lower() == "udp" else "t"
    ver = _tls_ver_code(tls_version)
    sni = "d" if has_sni else "i"
    # Filter GREASE values (0x?a?a)
    clean_ciphers = sorted({c for c in (ciphers or []) if (c & 0x0F0F) != 0x0A0A})
    clean_exts = sorted({e for e in (extensions or []) if (e & 0x0F0F) != 0x0A0A})
    cipher_cnt = f"{min(len(clean_ciphers), 99):02d}"
    ext_cnt = f"{min(len(clean_exts), 99):02d}"
    alpn_clean = (alpn or "00").strip()
    alpn_code = (alpn_clean[0] + alpn_clean[-1]) if len(alpn_clean) >= 2 else "00"

    part_a = f"{p}{ver}{sni}{cipher_cnt}{ext_cnt}{alpn_code}"
    part_b = _sha256_12([f"{c:04x}" for c in clean_ciphers])
    part_c = _sha256_12([f"{e:04x}" for e in clean_exts if e not in (0, 16)])
    return f"{part_a}_{part_b}_{part_c}"


def compute_ja4s_server(
    proto: str = "t",
    tls_version: str | int = "1.3",
    chosen_cipher: int = 0x1301,
    extensions: list[int] | None = None,
    alpn: str = "h2",
) -> str:
    """Compute a JA4S TLS server fingerprint without decrypting payloads."""
    p = "q" if proto.lower().startswith("q") or proto.lower() == "udp" else "t"
    ver = _tls_ver_code(tls_version)
    clean_exts = sorted({e for e in (extensions or []) if (e & 0x0F0F) != 0x0A0A})
    ext_cnt = f"{min(len(clean_exts), 99):02d}"
    alpn_clean = (alpn or "00").strip()
    alpn_code = (alpn_clean[0] + alpn_clean[-1]) if len(alpn_clean) >= 2 else "00"
    part_a = f"{p}{ver}{ext_cnt}{alpn_code}"
    part_b = f"{int(chosen_cipher):04x}"
    part_c = _sha256_12([f"{e:04x}" for e in clean_exts])
    return f"{part_a}_{part_b}_{part_c}"


@dataclass(slots=True)
class NDRAlertSignal:
    alert_type: str
    severity: str
    src_ip: str
    dst_ip: str | None
    dst_port: int | None
    title: str
    reasons: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


def detect_c2_beaconing(
    timestamps: list[float],
    src_ip: str,
    dst_ip: str,
    min_intervals: int = 5,
    max_cv: float = 0.18,
    min_mean_iat: float = 1.0,
) -> NDRAlertSignal | None:
    """Detect low-and-slow periodic C2 check-ins using IAT coefficient of variation & lag-1 autocorrelation."""
    if len(timestamps) < min_intervals + 1:
        return None
    ts_sorted = np.sort(np.asarray(timestamps, dtype=np.float64))
    iats = np.diff(ts_sorted)
    iats = iats[iats > 0.05]
    if len(iats) < min_intervals:
        return None
    mean_iat = float(np.mean(iats))
    std_iat = float(np.std(iats))
    if mean_iat < min_mean_iat:
        return None
    cv = std_iat / max(mean_iat, 1e-6)
    # Compute lag-1 autocorrelation when variance is non-zero
    autocorr = 0.0
    if len(iats) >= 4 and std_iat > 1e-6:
        centered = iats - mean_iat
        denom = float(np.dot(centered, centered))
        if denom > 0:
            autocorr = float(np.dot(centered[:-1], centered[1:]) / denom)

    if cv <= max_cv or (cv <= 0.28 and autocorr >= 0.45):
        sev = "High" if cv <= 0.08 else "Medium"
        return NDRAlertSignal(
            alert_type="C2Beaconing",
            severity=sev,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=None,
            title=f"Periodic C2 Beaconing {src_ip} → {dst_ip}",
            reasons=[
                f"Highly periodic check-in interval: mean={mean_iat:.2f}s, jitter(CV)={cv:.3f} (threshold: ≤{max_cv})",
                f"Lag-1 IAT autocorrelation={autocorr:.2f} across {len(iats)} intervals",
            ],
            evidence={"mean_iat_s": round(mean_iat, 3), "std_iat_s": round(std_iat, 3), "cv": round(cv, 4), "autocorr_lag1": round(autocorr, 3), "samples": len(iats)},
        )
    return None


def detect_lateral_and_brute(
    src_ip: str,
    dst_ip_ports: dict[str, set[int]],
    syn_counts_by_port: dict[int, int],
) -> list[NDRAlertSignal]:
    """Detect SMB/RDP/WinRM lateral fan-out and SSH/RDP brute-force spikes."""
    signals: list[NDRAlertSignal] = []

    # 1. Lateral movement: contacting SMB/RDP/WinRM across >= 3 internal hosts
    lat_hosts = [ip for ip, ports in dst_ip_ports.items() if ports & LATERAL_PORTS]
    if len(lat_hosts) >= 3:
        used_ports = sorted({p for ip in lat_hosts for p in (dst_ip_ports[ip] & LATERAL_PORTS)})
        signals.append(
            NDRAlertSignal(
                alert_type="LateralMovement",
                severity="High",
                src_ip=src_ip,
                dst_ip="MULTIPLE",
                dst_port=used_ports[0] if used_ports else None,
                title=f"Lateral Movement Fan-Out from {src_ip}",
                reasons=[
                    f"Contacted {len(lat_hosts)} internal hosts on admin/lateral ports {used_ports}",
                ],
                evidence={"target_hosts": lat_hosts[:15], "ports": used_ports},
            )
        )

    # 2. Brute force: repeated SYN attempts to SSH/RDP/FTP/Telnet
    for port in BRUTE_FORCE_PORTS:
        cnt = syn_counts_by_port.get(port, 0)
        if cnt >= 15:
            signals.append(
                NDRAlertSignal(
                    alert_type="BruteForce",
                    severity="High" if cnt >= 30 else "Medium",
                    src_ip=src_ip,
                    dst_ip=None,
                    dst_port=port,
                    title=f"Brute-Force Connection Spike on port {port} from {src_ip}",
                    reasons=[f"Observed {cnt} connection attempts to auth port {port} in window (threshold: 15)"],
                    evidence={"port": port, "attempts": cnt},
                )
            )
    return signals


def detect_arp_spoofing(ip_to_macs: dict[str, set[str]]) -> list[NDRAlertSignal]:
    """Flag IPs observed with multiple distinct MAC addresses (potential ARP cache poisoning)."""
    signals: list[NDRAlertSignal] = []
    for ip, macs in ip_to_macs.items():
        clean_macs = sorted(m for m in macs if m and m != "00:00:00:00:00:00")
        if len(clean_macs) >= 2:
            signals.append(
                NDRAlertSignal(
                    alert_type="ARPSpoofing",
                    severity="Critical",
                    src_ip=ip,
                    dst_ip=None,
                    dst_port=None,
                    title=f"ARP Spoofing / IP-MAC Conflict for {ip}",
                    reasons=[f"IP {ip} claimed by {len(clean_macs)} distinct MACs: {', '.join(clean_macs[:4])}"],
                    evidence={"ip": ip, "macs": clean_macs[:8]},
                )
            )
    return signals


def detect_exfiltration_ratio(
    src_ip: str,
    dst_ip: str,
    tx_bytes: int,
    rx_bytes: int,
    min_tx_bytes: int = 50_000,
    min_ratio: float = 8.0,
) -> NDRAlertSignal | None:
    """Flag abnormally high outbound-to-inbound byte transfer ratios."""
    if tx_bytes < min_tx_bytes:
        return None
    ratio = tx_bytes / max(rx_bytes, 1)
    if ratio >= min_ratio:
        return NDRAlertSignal(
            alert_type="Exfiltration",
            severity="High" if tx_bytes >= 500_000 else "Medium",
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=None,
            title=f"High Outbound Transfer Ratio {src_ip} → {dst_ip}",
            reasons=[
                f"Outbound/inbound ratio {ratio:.1f}x ({tx_bytes:,} B sent vs {rx_bytes:,} B received; threshold: {min_ratio:.1f}x)",
            ],
            evidence={"tx_bytes": tx_bytes, "rx_bytes": rx_bytes, "ratio": round(ratio, 2)},
        )
    return None
