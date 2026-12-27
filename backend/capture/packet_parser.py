"""Normalized packet parsing helpers (Scapy primary + PyShark/TShark utilities)."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Packet as ScapyPacket

DNS_QTYPE_MAP: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}


@dataclass(slots=True)
class NormalizedPacket:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    length: int
    tcp_flags: str | None = None
    info: str = ""
    dns_query: str | None = None
    dns_qtype: str | None = None
    dns_rcode: int | None = None
    is_flagged: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "tcp_flags": self.tcp_flags,
            "info": self.info,
            "dns_query": self.dns_query,
            "dns_qtype": self.dns_qtype,
            "dns_rcode": self.dns_rcode,
            "is_flagged": self.is_flagged,
        }


def _classify_app_protocol(transport: str, src_port: int | None, dst_port: int | None, has_dns: bool) -> str:
    if has_dns:
        return "DNS"
    ports = {p for p in (src_port, dst_port) if p is not None}
    if 53 in ports:
        return "DNS"
    if transport == "TCP":
        if 443 in ports or 8443 in ports:
            return "TLS"
        if 80 in ports or 8080 in ports or 8000 in ports:
            return "HTTP"
        return "TCP"
    if transport == "UDP":
        if 443 in ports:
            return "TLS"
        return "UDP"
    return transport or "Other"


def _tcp_flags_str(flags_val: Any) -> str:
    """Normalize Scapy TCP flags into compact ordered string like 'S', 'SA', 'A', 'R'."""
    raw = str(flags_val) if flags_val is not None else ""
    return raw or ""


def parse_scapy_packet(pkt: ScapyPacket) -> NormalizedPacket | None:
    """Parse a Scapy packet into a NormalizedPacket record."""
    try:
        ts_val = float(getattr(pkt, "time", 0.0) or 0.0)
        ts = datetime.fromtimestamp(ts_val, tz=timezone.utc) if ts_val > 0 else datetime.now(timezone.utc)
    except (ValueError, OSError, OverflowError):
        ts = datetime.now(timezone.utc)

    length = int(len(pkt)) if pkt is not None else 0
    src_ip = "0.0.0.0"
    dst_ip = "0.0.0.0"
    src_port: int | None = None
    dst_port: int | None = None
    protocol = "Other"
    tcp_flags: str | None = None
    dns_query: str | None = None
    dns_qtype: str | None = None
    dns_rcode: int | None = None
    info = ""

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        src_ip = str(getattr(arp, "psrc", "0.0.0.0"))
        dst_ip = str(getattr(arp, "pdst", "0.0.0.0"))
        op = int(getattr(arp, "op", 0) or 0)
        protocol = "ARP"
        info = f"Who has {dst_ip}? Tell {src_ip}" if op == 1 else f"{src_ip} is at {getattr(arp, 'hwsrc', '')}"
        return NormalizedPacket(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=None,
            dst_port=None,
            protocol=protocol,
            length=length,
            info=info,
        )

    if pkt.haslayer(IP):
        ip = pkt[IP]
        src_ip = str(ip.src)
        dst_ip = str(ip.dst)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_ip = str(ip6.src)
        dst_ip = str(ip6.dst)
    else:
        return None

    has_dns = pkt.haslayer(DNS)
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = _tcp_flags_str(tcp.flags)
        protocol = _classify_app_protocol("TCP", src_port, dst_port, has_dns)
        info = f"{src_port} -> {dst_port} [{tcp_flags}] Seq={tcp.seq}"
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        protocol = _classify_app_protocol("UDP", src_port, dst_port, has_dns)
        info = f"{src_port} -> {dst_port} Len={int(udp.len or length)}"
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        protocol = "ICMP"
        icmp_type = int(getattr(icmp, "type", 0) or 0)
        label = {8: "Echo Request", 0: "Echo Reply", 3: "Dest Unreachable", 11: "TTL Exceeded"}.get(
            icmp_type, f"Type {icmp_type}"
        )
        info = f"ICMP {label}"
    else:
        protocol = "Other"
        info = f"IP packet len={length}"

    if has_dns:
        dns = pkt[DNS]
        dns_rcode = int(getattr(dns, "rcode", 0) or 0)
        is_response = int(getattr(dns, "qr", 0) or 0) == 1
        if pkt.haslayer(DNSQR):
            q = pkt[DNSQR]
            raw_qname = getattr(q, "qname", b"")
            if isinstance(raw_qname, bytes):
                dns_query = raw_qname.decode("utf-8", errors="ignore").rstrip(".")
            else:
                dns_query = str(raw_qname).rstrip(".")
            qtype_num = int(getattr(q, "qtype", 1) or 1)
            dns_qtype = DNS_QTYPE_MAP.get(qtype_num, str(qtype_num))
        if is_response:
            rcode_label = "NXDOMAIN" if dns_rcode == 3 else f"rcode={dns_rcode}"
            info = f"DNS Resp {dns_qtype or ''} {dns_query or ''} ({rcode_label})".strip()
        else:
            info = f"DNS Query {dns_qtype or ''} {dns_query or ''}".strip()

    return NormalizedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        tcp_flags=tcp_flags,
        info=info[:500],
        dns_query=dns_query[:500] if dns_query else None,
        dns_qtype=dns_qtype,
        dns_rcode=dns_rcode,
    )


TSHARK_FIELD_SEPARATOR = "\x1f"

TSHARK_FIELDS: list[str] = [
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags.str",
    "udp.srcport",
    "udp.dstport",
    "icmp.type",
    "_ws.col.Protocol",
    "_ws.col.Info",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.rcode",
]

EXCLUDED_PSEUDO_IFACES = {
    "ciscodump",
    "dpauxmon",
    "randpkt",
    "sdjournal",
    "sshdig",
    "sshdump",
    "udpdump",
    "wifidump",
    "dbus-system",
    "dbus-session",
    "nflog",
    "nfqueue",
    "bluetooth-monitor",
    "usbmon",
}


def normalize_tshark_tcp_flags(flags_str: str) -> str:
    """Convert TShark's tcp.flags.str (e.g. '·······A·S··') to compact Scapy-style flags ('SA')."""
    if not flags_str:
        return ""
    # Order matches Scapy: F, S, R, P, A, U, E, C
    out = []
    for ch in ("F", "S", "R", "P", "A", "U", "E", "C"):
        if ch in flags_str:
            out.append(ch)
    return "".join(out)


def _safe_int(raw: str) -> int | None:
    val = (raw or "").strip()
    if not val:
        return None
    if "," in val:
        val = val.split(",", 1)[0].strip()
    try:
        return int(val, 0)
    except ValueError:
        try:
            return int(float(val))
        except ValueError:
            return None


def parse_tshark_fields_line(line: str) -> NormalizedPacket | None:
    """Parse one line of `tshark -T fields -E separator=\\x1f` output into NormalizedPacket."""
    raw = line.rstrip("\r\n")
    if not raw:
        return None
    parts = raw.split(TSHARK_FIELD_SEPARATOR)
    if len(parts) < len(TSHARK_FIELDS):
        parts.extend([""] * (len(TSHARK_FIELDS) - len(parts)))

    (
        epoch_s,
        len_s,
        ip_src,
        ip6_src,
        ip_dst,
        ip6_dst,
        arp_src,
        arp_dst,
        tcp_sport,
        tcp_dport,
        tcp_flags_raw,
        udp_sport,
        udp_dport,
        icmp_type_s,
        col_proto,
        col_info,
        dns_qname,
        dns_qtype_s,
        dns_rcode_s,
    ) = parts[: len(TSHARK_FIELDS)]

    try:
        ts_val = float(epoch_s.strip()) if epoch_s.strip() else 0.0
        ts = datetime.fromtimestamp(ts_val, tz=timezone.utc) if ts_val > 0 else datetime.now(timezone.utc)
    except (ValueError, OSError, OverflowError):
        ts = datetime.now(timezone.utc)

    length = _safe_int(len_s) or 0
    src_ip = (ip_src or ip6_src or arp_src or "").strip()
    dst_ip = (ip_dst or ip6_dst or arp_dst or "").strip()
    if not src_ip and not dst_ip:
        return None
    src_ip = src_ip or "0.0.0.0"
    dst_ip = dst_ip or "0.0.0.0"

    has_tcp = bool(tcp_sport or tcp_dport or tcp_flags_raw)
    has_udp = bool(udp_sport or udp_dport)
    has_arp = bool(arp_src or arp_dst or col_proto.upper() == "ARP")
    has_icmp = bool(icmp_type_s or col_proto.upper() in ("ICMP", "ICMPV6"))
    has_dns = bool(dns_qname or col_proto.upper() in ("DNS", "MDNS"))

    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str | None = None
    transport = "Other"

    if has_arp:
        protocol = "ARP"
    elif has_tcp:
        transport = "TCP"
        src_port = _safe_int(tcp_sport)
        dst_port = _safe_int(tcp_dport)
        tcp_flags = normalize_tshark_tcp_flags(tcp_flags_raw) or None
        protocol = _classify_app_protocol(transport, src_port, dst_port, has_dns)
    elif has_udp:
        transport = "UDP"
        src_port = _safe_int(udp_sport)
        dst_port = _safe_int(udp_dport)
        protocol = _classify_app_protocol(transport, src_port, dst_port, has_dns)
    elif has_icmp:
        protocol = "ICMP"
    else:
        cp = col_proto.upper().strip()
        if "TLS" in cp or "SSL" in cp or "QUIC" in cp:
            protocol = "TLS"
        elif "HTTP" in cp:
            protocol = "HTTP"
        elif "DNS" in cp:
            protocol = "DNS"
        elif "TCP" in cp:
            protocol = "TCP"
        elif "UDP" in cp:
            protocol = "UDP"
        elif "ICMP" in cp:
            protocol = "ICMP"
        else:
            protocol = "Other"

    # Refine HTTP/TLS if TShark dissected app layer on non-standard port
    cp_upper = col_proto.upper().strip()
    if protocol == "TCP" and ("TLS" in cp_upper or "SSL" in cp_upper):
        protocol = "TLS"
    elif protocol == "TCP" and "HTTP" in cp_upper:
        protocol = "HTTP"
    elif protocol == "UDP" and "QUIC" in cp_upper:
        protocol = "TLS"

    dns_query = dns_qname.split(",", 1)[0].strip().rstrip(".") or None if dns_qname else None
    dns_qtype_num = _safe_int(dns_qtype_s)
    dns_qtype = DNS_QTYPE_MAP.get(dns_qtype_num, str(dns_qtype_num)) if dns_qtype_num is not None else None
    dns_rcode = _safe_int(dns_rcode_s)

    info = (col_info or "").strip()
    if not info:
        if protocol == "DNS" and dns_query:
            info = f"DNS {dns_qtype or ''} {dns_query}".strip()
        elif src_port is not None and dst_port is not None:
            flag_txt = f" [{tcp_flags}]" if tcp_flags else ""
            info = f"{src_port} -> {dst_port}{flag_txt} Len={length}"
        else:
            info = f"{protocol} packet len={length}"

    return NormalizedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        tcp_flags=tcp_flags,
        info=info[:500],
        dns_query=dns_query[:500] if dns_query else None,
        dns_qtype=dns_qtype,
        dns_rcode=dns_rcode,
    )


def _pick_default_interface(interfaces: list[dict[str, str]]) -> str | None:
    if not interfaces:
        return None
    names = [i["name"] for i in interfaces]
    # Prefer real active wireless/ethernet interfaces over `any` or `lo`
    for prefix in ("wlan", "wlp", "eth", "enp", "eno", "en"):
        for n in names:
            if n.startswith(prefix):
                return n
    for n in names:
        if n not in ("lo", "any", "bluetooth0"):
            return n
    if "any" in names:
        return "any"
    return names[0]


def check_tshark_status(tshark_path: str = "tshark") -> dict[str, Any]:
    """Check whether TShark is installed and whether live capture is permitted."""
    resolved = shutil.which(tshark_path) or None
    if not resolved:
        return {
            "available": False,
            "path": None,
            "version": None,
            "live_capture_ready": False,
            "default_interface": None,
            "interfaces": [],
            "message": "tshark not found on PATH. Install Wireshark/TShark for live capture; PCAP upload and Replay Mode remain fully available.",
        }

    version = None
    try:
        ver_proc = subprocess.run(
            [resolved, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        first_line = (ver_proc.stdout or ver_proc.stderr or "").splitlines()
        version = first_line[0].strip() if first_line else None
    except Exception:
        version = None

    all_interfaces: list[dict[str, str]] = []
    real_interfaces: list[dict[str, str]] = []
    live_ready = False
    message = "TShark available and ready for live capture."
    try:
        iface_proc = subprocess.run(
            [resolved, "-D"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        stderr_text = (iface_proc.stderr or "").strip()
        stdout_text = (iface_proc.stdout or "").strip()
        for line in stdout_text.splitlines():
            if ". " in line:
                idx, rest = line.split(". ", 1)
                if " (" in rest and rest.endswith(")"):
                    name, desc = rest.rsplit(" (", 1)
                    desc = desc[:-1]
                else:
                    name, desc = rest, rest
                entry_name = name.strip()
                if entry_name in EXCLUDED_PSEUDO_IFACES or entry_name.startswith("usbmon"):
                    kind = "extcap" if entry_name in {"ciscodump", "dpauxmon", "randpkt", "sdjournal", "sshdig", "sshdump", "udpdump", "wifidump", "btmon", "usbpcap"} else "virtual"
                elif entry_name in ("lo", "any"):
                    kind = "virtual"
                else:
                    kind = "physical"
                entry = {"id": idx.strip(), "name": entry_name, "description": desc.strip(), "kind": kind}
                all_interfaces.append(entry)
                if entry_name not in EXCLUDED_PSEUDO_IFACES and not entry_name.startswith("usbmon"):
                    real_interfaces.append(entry)

        if "Operation not permitted" in stderr_text or "Permission denied" in stderr_text:
            live_ready = False
            message = (
                f"TShark found ({version or resolved}), but live capture lacks permission "
                f"({stderr_text.splitlines()[0]}). Add your user to the 'wireshark' group "
                "(sudo usermod -aG wireshark $USER) or run outside a restricted sandbox."
            )
        elif real_interfaces:
            live_ready = True
            default_iface = _pick_default_interface(real_interfaces)
            message = f"Live capture ready via {version or 'TShark'} ({len(real_interfaces)} interface(s), {len(all_interfaces) - len(real_interfaces)} extcap/aux; default: {default_iface})."
        else:
            live_ready = False
            message = (
                f"TShark found ({version or resolved}), but no live local interfaces are accessible."
            )
    except Exception as exc:
        live_ready = False
        message = f"TShark found, but interface check failed: {exc}"

    default_iface = _pick_default_interface(real_interfaces)
    extcap_ifaces = [i for i in all_interfaces if i.get("kind") == "extcap"]
    return {
        "available": True,
        "path": resolved,
        "version": version,
        "live_capture_ready": live_ready,
        "default_interface": default_iface,
        "interfaces": real_interfaces,
        "extcap_interfaces": extcap_ifaces,
        "all_interfaces": all_interfaces,
        "message": message,
    }
