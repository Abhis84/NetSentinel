#!/usr/bin/env python3
"""Generate realistic, labeled defensive synthetic PCAP files for NetSentinel lab evaluation.

Safety notice: Uses RFC1918 / RFC5737 documentation lab addresses only. Contains no
offensive exploit payloads or active scanning code.
"""

from __future__ import annotations

import math
import random
import string
import sys
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = ROOT / "data" / "samples"

RNG = random.Random(20261227)


def _mac(seed: int) -> str:
    return f"02:00:00:00:{(seed >> 8) & 0xFF:02x}:{seed & 0xFF:02x}"


def _eth(src_seed: int, dst_seed: int):
    return Ether(src=_mac(src_seed), dst=_mac(dst_seed))


def _tcp_handshake_and_http(src_ip: str, dst_ip: str, sport: int, dport: int, start_ts: float, payload_size: int = 240):
    pkts = []
    t = start_ts
    # SYN
    p1 = _eth(1, 2) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="S", seq=1000)
    p1.time = t
    pkts.append(p1)
    # SYN-ACK
    t += 0.015
    p2 = _eth(2, 1) / IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=2000, ack=1001)
    p2.time = t
    pkts.append(p2)
    # ACK
    t += 0.01
    p3 = _eth(1, 2) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=2001)
    p3.time = t
    pkts.append(p3)
    # Data push
    t += 0.02
    req_bytes = (b"GET /status HTTP/1.1\r\nHost: lab.local\r\n\r\n" if dport in (80, 8080) else b"T" * 120)
    p4 = _eth(1, 2) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=1001, ack=2001) / Raw(load=req_bytes)
    p4.time = t
    pkts.append(p4)
    # Server response
    t += 0.03
    p5 = _eth(2, 1) / IP(src=dst_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=2001, ack=1001 + len(req_bytes)) / Raw(load=b"A" * payload_size)
    p5.time = t
    pkts.append(p5)
    # FIN
    t += 0.02
    p6 = _eth(1, 2) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="FA", seq=1001 + len(req_bytes), ack=2001 + payload_size)
    p6.time = t
    pkts.append(p6)
    return pkts


DNS_QTYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "NULL": 10, "MX": 15, "TXT": 16, "AAAA": 28, "ANY": 255}


def _dns_query_pair(src_ip: str, dns_server: str, qname: str, qtype: str, rcode: int, start_ts: float):
    pkts = []
    qtype_code = DNS_QTYPE_CODES.get(qtype.upper(), 1)
    sport = RNG.randint(40000, 62000)
    q = _eth(3, 4) / IP(src=src_ip, dst=dns_server) / UDP(sport=sport, dport=53) / DNS(rd=1, qd=DNSQR(qname=qname, qtype=qtype_code))
    q.time = start_ts
    pkts.append(q)
    resp = _eth(4, 3) / IP(src=dns_server, dst=src_ip) / UDP(sport=53, dport=sport) / DNS(
        qr=1, aa=0, rd=1, ra=1, rcode=rcode,
        qd=DNSQR(qname=qname, qtype=qtype_code),
        an=DNSRR(rrname=qname, type="A", rdata="192.0.2.10") if rcode == 0 and qtype == "A" else None,
    )
    resp.time = start_ts + 0.025
    pkts.append(resp)
    return pkts


def build_benign_packets(base_ts: float, duration_sec: int = 25) -> list:
    pkts = []
    clients = ["192.168.10.11", "192.168.10.12", "192.168.10.13", "192.168.10.14"]
    servers = ["10.10.0.10", "10.10.0.20", "10.10.0.30"]
    dns_server = "10.10.0.53"
    normal_domains = [
        "intranet.lab.local",
        "docs.internal.local",
        "metrics.lab.local",
        "portal.example.org",
        "api.example.com",
        "cdn.example.net",
        "updates.lab.local",
    ]
    for sec in range(duration_sec):
        t = base_ts + sec
        # HTTP / TLS sessions
        for _ in range(2):
            c = RNG.choice(clients)
            s = RNG.choice(servers)
            dport = RNG.choice([80, 443, 443, 8080])
            pkts.extend(_tcp_handshake_and_http(c, s, RNG.randint(35000, 60000), dport, t + RNG.uniform(0, 0.7), RNG.randint(120, 600)))
        # Normal DNS lookup
        if sec % 2 == 0:
            pkts.extend(_dns_query_pair(RNG.choice(clients), dns_server, RNG.choice(normal_domains), "A", 0, t + 0.4))
        # Occasional ICMP ping
        if sec % 4 == 0:
            c = RNG.choice(clients)
            req = _eth(5, 6) / IP(src=c, dst=servers[0]) / ICMP(type=8, id=100, seq=sec) / Raw(load=b"ping" * 8)
            req.time = t + 0.55
            rep = _eth(6, 5) / IP(src=servers[0], dst=c) / ICMP(type=0, id=100, seq=sec) / Raw(load=b"ping" * 8)
            rep.time = t + 0.57
            pkts.extend([req, rep])
        # Occasional ARP
        if sec % 6 == 0:
            arp = Ether(src=_mac(11), dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc="192.168.10.11", pdst="192.168.10.1")
            arp.time = t + 0.8
            pkts.append(arp)
    return pkts


def build_port_scan_packets(base_ts: float) -> list:
    pkts = []
    scanner = "10.0.0.45"
    target = "192.168.10.50"
    # Vertical SYN scan across 28 ports within 3 seconds
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9000, 9200, 27017]
    t = base_ts
    for idx, dport in enumerate(ports):
        p = _eth(45, 50) / IP(src=scanner, dst=target) / TCP(sport=44000 + idx, dport=dport, flags="S", seq=5000 + idx)
        p.time = t + idx * 0.08
        pkts.append(p)
        if dport in (22, 80, 443):
            sa = _eth(50, 45) / IP(src=target, dst=scanner) / TCP(sport=dport, dport=44000 + idx, flags="SA", seq=7000 + idx, ack=5001 + idx)
            sa.time = p.time + 0.008
            pkts.append(sa)
        elif idx % 3 == 0:
            rst = _eth(50, 45) / IP(src=target, dst=scanner) / TCP(sport=dport, dport=44000 + idx, flags="RA", seq=0, ack=5001 + idx)
            rst.time = p.time + 0.006
            pkts.append(rst)

    # Horizontal sweep across 14 hosts on port 445 in the next window
    sweeper = "10.0.0.46"
    t2 = base_ts + 6.0
    for host_id in range(1, 15):
        dst = f"192.168.10.{100 + host_id}"
        p = _eth(46, 100 + host_id) / IP(src=sweeper, dst=dst) / TCP(sport=50000 + host_id, dport=445, flags="S", seq=9000 + host_id)
        p.time = t2 + host_id * 0.12
        pkts.append(p)
    return pkts


def build_syn_flood_packets(base_ts: float) -> list:
    pkts = []
    target = "10.10.0.10"
    t = base_ts
    # Distributed spoofed RFC1918 lab SYN flood: 140 SYNs in 3.5 seconds, only 3 SYN-ACKs
    for i in range(140):
        src_ip = f"172.16.{(i // 20) + 1}.{(i % 20) + 10}"
        p = _eth(200 + (i % 20), 10) / IP(src=src_ip, dst=target) / TCP(sport=RNG.randint(1024, 65000), dport=443, flags="S", seq=RNG.randint(1000, 999999))
        p.time = t + i * 0.025
        pkts.append(p)
        if i in (5, 45, 95):
            sa = _eth(10, 200) / IP(src=target, dst=src_ip) / TCP(sport=443, dport=p[TCP].sport, flags="SA", seq=1234, ack=p[TCP].seq + 1)
            sa.time = p.time + 0.01
            pkts.append(sa)
    return pkts


def build_dos_flood_packets(base_ts: float) -> list:
    pkts = []
    target = "10.10.0.20"
    # Phase 1: volumetric UDP flood (180 large packets from a single attacker in 2.5s)
    attacker_udp = "10.0.0.77"
    for i in range(180):
        p = _eth(77, 20) / IP(src=attacker_udp, dst=target) / UDP(sport=RNG.randint(10000, 60000), dport=8080) / Raw(load=b"U" * 1024)
        p.time = base_ts + i * 0.013
        pkts.append(p)
    # Phase 2: ICMP echo flood in the next window (110 echo requests)
    attacker_icmp = "10.0.0.78"
    t2 = base_ts + 6.0
    for i in range(110):
        p = _eth(78, 20) / IP(src=attacker_icmp, dst=target) / ICMP(type=8, id=900, seq=i) / Raw(load=b"X" * 512)
        p.time = t2 + i * 0.02
        pkts.append(p)
    return pkts


def _random_high_entropy_label(length: int) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(RNG.choice(alphabet) for _ in range(length))


def build_dns_anomaly_packets(base_ts: float) -> list:
    pkts = []
    host = "192.168.10.88"
    dns_server = "10.10.0.53"
    t = base_ts
    # 28 suspicious DNS queries in 4 seconds: long high-entropy tunneling labels, TXT/NULL/ANY, NXDOMAIN bursts
    for i in range(28):
        if i % 3 == 0:
            sub = f"{_random_high_entropy_label(28)}.{_random_high_entropy_label(20)}"
            qname = f"{sub}.tunnel-sim.local"
            qtype = "TXT" if i % 6 == 0 else "NULL"
            rcode = 0
        elif i % 3 == 1:
            sub = _random_high_entropy_label(22)
            qname = f"{sub}.dga-sim.local"
            qtype = "A"
            rcode = 3  # NXDOMAIN
        else:
            sub = _random_high_entropy_label(18)
            qname = f"{sub}.exfil-check.local"
            qtype = "ANY"
            rcode = 3
        pkts.extend(_dns_query_pair(host, dns_server, qname, qtype, rcode, t + i * 0.13))
    return pkts


def generate_all(out_dir: Path = DEFAULT_OUT_DIR) -> dict[str, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = 1766800000.0  # Fixed deterministic base timestamp

    datasets = {
        "benign_traffic.pcap": sorted(build_benign_packets(base, duration_sec=30), key=lambda p: p.time),
        "port_scan.pcap": sorted(build_benign_packets(base, duration_sec=10) + build_port_scan_packets(base + 11.0), key=lambda p: p.time),
        "syn_flood.pcap": sorted(build_benign_packets(base, duration_sec=10) + build_syn_flood_packets(base + 11.0), key=lambda p: p.time),
        "dos_flood.pcap": sorted(build_benign_packets(base, duration_sec=10) + build_dos_flood_packets(base + 11.0), key=lambda p: p.time),
        "dns_anomalies.pcap": sorted(build_benign_packets(base, duration_sec=10) + build_dns_anomaly_packets(base + 11.0), key=lambda p: p.time),
        "mixed_attack_lab.pcap": sorted(
            build_benign_packets(base, duration_sec=50)
            + build_port_scan_packets(base + 11.0)
            + build_syn_flood_packets(base + 23.0)
            + build_dos_flood_packets(base + 30.0)
            + build_dns_anomaly_packets(base + 42.0),
            key=lambda p: p.time,
        ),
    }

    counts: dict[str, int] = {}
    for fname, pkts in datasets.items():
        fpath = out_dir / fname
        wrpcap(str(fpath), pkts)
        counts[fname] = len(pkts)
        print(f"Generated {fpath.name}: {len(pkts)} packets ({fpath.stat().st_size:,} bytes)")
    return counts


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT_DIR
    generate_all(target)
