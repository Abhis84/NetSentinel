"""Configurable rule/heuristic detectors for fast, deterministic NIDS visibility."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from statistics import median
from typing import Any

from backend.config import settings
from backend.engine.feature_extractor import FlowRecord


@dataclass(slots=True)
class RuleHit:
    alert_type: str  # PortScan | SYNFlood | DoS | DNSAnomaly
    rule_id: str
    severity: str  # Low | Medium | High | Critical
    confidence: float
    title: str
    reasons: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


class RuleDetectorEngine:
    """Evaluates extracted flows against configurable heuristic thresholds and baseline spikes."""

    def __init__(self, baseline_window_count: int | None = None) -> None:
        self.baseline_window_count = baseline_window_count or settings.baseline_windows
        self._pps_history: deque[float] = deque(maxlen=max(self.baseline_window_count, 4))
        self._bps_history: deque[float] = deque(maxlen=max(self.baseline_window_count, 4))

    def reset_baseline(self) -> None:
        self._pps_history.clear()
        self._bps_history.clear()

    def _baseline_values(self) -> tuple[float, float]:
        if len(self._pps_history) < 2:
            return 0.0, 0.0
        return float(median(self._pps_history)), float(median(self._bps_history))

    def evaluate(self, flow: FlowRecord) -> list[RuleHit]:
        f = flow.features
        hits: list[RuleHit] = []

        # 1. Port Scan (vertical, horizontal, stealth SYN-only)
        u_ports = f.get("unique_dst_ports", 0.0)
        u_ips = f.get("unique_dst_ips", 0.0)
        syn_ratio = f.get("syn_ratio", 0.0)
        syn_count = f.get("syn_count", 0.0)
        pkt_count = f.get("packet_count", 0.0)

        portscan_reasons: list[str] = []
        portscan_subtype = None
        if u_ports >= settings.portscan_unique_ports and pkt_count >= settings.portscan_unique_ports and f.get("dns_ratio", 0.0) < 0.5:
            portscan_subtype = "vertical"
            portscan_reasons.append(
                f"Contacted {int(u_ports)} unique destination ports (threshold: {settings.portscan_unique_ports})"
            )
        if u_ips >= settings.portscan_unique_hosts and flow.is_aggregate:
            portscan_subtype = "horizontal" if portscan_subtype is None else "vertical+horizontal"
            portscan_reasons.append(
                f"Swept {int(u_ips)} unique destination hosts (threshold: {settings.portscan_unique_hosts})"
            )
        if portscan_reasons and syn_ratio >= settings.portscan_syn_only_ratio and syn_count >= 5:
            portscan_reasons.append(
                f"Stealth SYN-only pattern detected (SYN ratio {syn_ratio:.2f}, threshold: {settings.portscan_syn_only_ratio:.2f})"
            )
        if portscan_reasons:
            sev = "High" if (u_ports >= settings.portscan_unique_ports * 2 or u_ips >= settings.portscan_unique_hosts * 2) else "Medium"
            conf = min(0.98, 0.72 + 0.01 * max(u_ports - settings.portscan_unique_ports, u_ips - settings.portscan_unique_hosts))
            hits.append(
                RuleHit(
                    alert_type="PortScan",
                    rule_id=f"RULE_PORTSCAN_{(portscan_subtype or 'SCAN').upper()}",
                    severity=sev,
                    confidence=round(conf, 3),
                    title=f"Port Scan ({portscan_subtype}) from {flow.src_ip}",
                    reasons=portscan_reasons,
                    evidence={
                        "unique_dst_ports": u_ports,
                        "unique_dst_ips": u_ips,
                        "syn_ratio": syn_ratio,
                        "syn_count": syn_count,
                        "threshold_ports": settings.portscan_unique_ports,
                        "threshold_hosts": settings.portscan_unique_hosts,
                    },
                )
            )

        # 2. TCP SYN Flood
        half_open = f.get("half_open_ratio", 0.0)
        syn_synack = f.get("syn_synack_ratio", 0.0)
        src_ent = f.get("src_ip_entropy", 0.0)
        if (
            syn_count >= settings.synflood_syn_count
            and half_open >= settings.synflood_half_open_ratio
            and syn_synack >= settings.synflood_syn_synack_ratio
            and u_ports <= 4  # Distinguish flood on target port(s) from wide port scan
        ):
            reasons = [
                f"High SYN burst: {int(syn_count)} SYN packets in window (threshold: {settings.synflood_syn_count})",
                f"Half-open ratio {half_open:.2f} (threshold: {settings.synflood_half_open_ratio:.2f})",
                f"SYN/SYN-ACK imbalance {syn_synack:.1f}x (threshold: {settings.synflood_syn_synack_ratio:.1f}x)",
            ]
            if src_ent >= 2.0:
                reasons.append(f"Distributed/spoofed source entropy {src_ent:.2f} bits")
            sev = "Critical" if syn_count >= settings.synflood_syn_count * 2 or src_ent >= 2.5 else "High"
            conf = min(0.99, 0.78 + 0.002 * syn_count)
            hits.append(
                RuleHit(
                    alert_type="SYNFlood",
                    rule_id="RULE_TCP_SYN_FLOOD",
                    severity=sev,
                    confidence=round(conf, 3),
                    title=f"TCP SYN Flood targeting {flow.dst_ip}",
                    reasons=reasons,
                    evidence={
                        "syn_count": syn_count,
                        "synack_count": f.get("synack_count", 0.0),
                        "half_open_ratio": half_open,
                        "syn_synack_ratio": syn_synack,
                        "src_ip_entropy": src_ent,
                        "threshold_syn_count": settings.synflood_syn_count,
                    },
                )
            )

        # 3. DoS Traffic Pattern (volumetric PPS/BPS spikes, ICMP/UDP flood)
        pps = f.get("packet_rate", 0.0)
        bps = f.get("byte_rate", 0.0)
        icmp_ratio = f.get("icmp_ratio", 0.0)
        udp_ratio = f.get("udp_ratio", 0.0)
        base_pps, base_bps = self._baseline_values()

        dos_reasons: list[str] = []
        icmp_count = pkt_count * icmp_ratio
        udp_count = pkt_count * udp_ratio

        if icmp_count >= settings.dos_icmp_count:
            dos_reasons.append(
                f"ICMP flood detected: {int(round(icmp_count))} ICMP packets (threshold: {settings.dos_icmp_count})"
            )
        if udp_count >= settings.dos_udp_count and f.get("dns_ratio", 0.0) < 0.5:
            dos_reasons.append(
                f"UDP flood detected: {int(round(udp_count))} UDP packets (threshold: {settings.dos_udp_count})"
            )
        if pps >= settings.dos_pps_threshold:
            dos_reasons.append(
                f"Packet rate spike: {pps:.1f} pps (threshold: {settings.dos_pps_threshold:.1f} pps)"
            )
        if bps >= settings.dos_bps_threshold:
            dos_reasons.append(
                f"Byte rate spike: {bps:,.0f} B/s (threshold: {settings.dos_bps_threshold:,.0f} B/s)"
            )
        if base_pps >= 5.0 and pps >= base_pps * settings.dos_spike_multiplier and pkt_count >= 50:
            dos_reasons.append(
                f"PPS is {pps / base_pps:.1f}x baseline ({base_pps:.1f} pps)"
            )
        if base_bps >= 2000.0 and bps >= base_bps * settings.dos_spike_multiplier and pkt_count >= 50:
            dos_reasons.append(
                f"Byte rate is {bps / base_bps:.1f}x baseline ({base_bps:,.0f} B/s)"
            )

        # Avoid double-labeling a pure SYN flood as generic volumetric DoS
        if dos_reasons and not (any(h.alert_type == "SYNFlood" for h in hits) and icmp_count < 10 and udp_count < 10):
            sev = "Critical" if (pps >= settings.dos_pps_threshold * 2 or bps >= settings.dos_bps_threshold * 2) else "High"
            conf = min(0.98, 0.74 + 0.04 * len(dos_reasons))
            hits.append(
                RuleHit(
                    alert_type="DoS",
                    rule_id="RULE_DOS_FLOOD",
                    severity=sev,
                    confidence=round(conf, 3),
                    title=f"DoS Traffic Spike targeting {flow.dst_ip}",
                    reasons=dos_reasons,
                    evidence={
                        "packet_rate": pps,
                        "byte_rate": bps,
                        "baseline_pps": round(base_pps, 2),
                        "baseline_bps": round(base_bps, 2),
                        "icmp_ratio": icmp_ratio,
                        "udp_ratio": udp_ratio,
                    },
                )
            )

        # Update rolling baseline with low/normal traffic only to prevent poisoning
        if not hits and pkt_count <= 40:
            self._pps_history.append(pps)
            self._bps_history.append(bps)

        # 4. DNS Anomaly (DGA entropy, tunneling length, TXT/NULL/ANY, NXDOMAIN, burst)
        dns_qcount = f.get("dns_query_count", 0.0)
        dns_max_ent = f.get("dns_max_subdomain_entropy", 0.0)
        dns_avg_ent = f.get("dns_avg_subdomain_entropy", 0.0)
        dns_max_len = f.get("dns_max_query_len", 0.0)
        dns_nxd = f.get("dns_nxdomain_ratio", 0.0)
        dns_unusual = f.get("dns_unusual_type_ratio", 0.0)

        if dns_qcount >= 2 or f.get("dns_ratio", 0.0) >= 0.4:
            dns_reasons: list[str] = []
            if dns_max_ent >= settings.dns_entropy_threshold:
                dns_reasons.append(
                    f"High subdomain Shannon entropy {dns_max_ent:.2f} (threshold: {settings.dns_entropy_threshold:.2f}, DGA-like)"
                )
            if dns_max_len >= settings.dns_query_len_threshold:
                dns_reasons.append(
                    f"Abnormally long DNS query ({int(dns_max_len)} chars, threshold: {settings.dns_query_len_threshold})"
                )
            if dns_unusual >= settings.dns_tunnel_type_ratio and dns_qcount >= 3:
                dns_reasons.append(
                    f"Elevated TXT/NULL/ANY query ratio {dns_unusual:.2f} (threshold: {settings.dns_tunnel_type_ratio:.2f})"
                )
            if dns_nxd >= settings.dns_nxdomain_ratio and dns_qcount >= 4:
                dns_reasons.append(
                    f"Excessive NXDOMAIN ratio {dns_nxd:.2f} (threshold: {settings.dns_nxdomain_ratio:.2f})"
                )
            if dns_qcount >= settings.dns_burst_rate:
                dns_reasons.append(
                    f"DNS query burst: {int(dns_qcount)} queries in window (threshold: {settings.dns_burst_rate})"
                )

            if dns_reasons:
                sev = "High" if (len(dns_reasons) >= 2 or dns_max_ent >= 4.0 or dns_max_len >= 65) else "Medium"
                conf = min(0.97, 0.70 + 0.06 * len(dns_reasons))
                hits.append(
                    RuleHit(
                        alert_type="DNSAnomaly",
                        rule_id="RULE_DNS_ANOMALY",
                        severity=sev,
                        confidence=round(conf, 3),
                        title=f"DNS Anomaly (Tunneling/DGA) from {flow.src_ip}",
                        reasons=dns_reasons,
                        evidence={
                            "dns_query_count": dns_qcount,
                            "dns_avg_subdomain_entropy": dns_avg_ent,
                            "dns_max_subdomain_entropy": dns_max_ent,
                            "dns_max_query_len": dns_max_len,
                            "dns_nxdomain_ratio": dns_nxd,
                            "dns_unusual_type_ratio": dns_unusual,
                        },
                    )
                )

        return hits
