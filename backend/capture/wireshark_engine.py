"""Deep Wireshark-parity packet analysis engine powered by TShark (3,000+ dissectors)."""

from __future__ import annotations

import base64
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from backend.capture.packet_parser import (
    TSHARK_FIELD_SEPARATOR,
    normalize_tshark_tcp_flags,
)
from backend.capture.sharkd_client import SharkdError, sharkd_pool
from backend.config import settings

ALLOWED_CONV_PROTOS = {"ip", "ipv6", "tcp", "udp"}
ALLOWED_FOLLOW_PROTOS = {"tcp", "udp", "http", "tls"}
ALLOWED_FOLLOW_MODES = {"ascii", "hex"}


def _tshark_bin() -> str:
    path = shutil.which(settings.default_tshark_path)
    if not path:
        raise RuntimeError("tshark binary not found on PATH. Install Wireshark/TShark to use deep inspection.")
    return path


def resolve_session_pcap(pcap_path_str: str | None) -> Path:
    """Validate that a session's PCAP file exists and resides inside the data directory."""
    if not pcap_path_str:
        raise FileNotFoundError("No PCAP/PCAPNG file is associated with this capture session.")
    candidate = Path(pcap_path_str).resolve()
    allowed_roots = [
        settings.upload_path.resolve(),
        settings.sample_path.resolve(),
        settings.live_capture_path.resolve(),
    ]
    if not any(candidate.is_relative_to(root) for root in allowed_roots):
        raise PermissionError("PCAP file path is outside allowed storage directories.")
    if not candidate.is_file() or candidate.stat().st_size == 0:
        raise FileNotFoundError(f"Capture file '{candidate.name}' is missing or empty.")
    return candidate


def _base64_to_hex_lines(b64_data: str) -> list[dict[str, str]]:
    """Decode sharkd base64 packet bytes into offset/hex/ASCII lines."""
    if not b64_data:
        return []
    raw = base64.b64decode(b64_data)
    lines: list[dict[str, str]] = []
    for off in range(0, len(raw), 16):
        chunk = raw[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append({"offset": f"{off:04x}", "hex": hex_part, "ascii": ascii_part})
    return lines


def _flatten_sharkd_tree_node(node: dict[str, Any], depth: int = 0) -> list[dict[str, Any]]:
    """Convert nested sharkd tree nodes into flat UI fields preserving exact byte offsets (`h`)."""
    out: list[dict[str, Any]] = []
    h = node.get("h")
    out.append({
        "text": node.get("l", ""),
        "depth": depth,
        "field_name": node.get("fn"),
        "filter_expr": node.get("f"),
        "byte_offset": h[0] if isinstance(h, list) and len(h) >= 2 else None,
        "byte_length": h[1] if isinstance(h, list) and len(h) >= 2 else None,
    })
    for child in node.get("n", []) or []:
        out.extend(_flatten_sharkd_tree_node(child, depth + 1))
    return out


def sharkd_query_frames(
    pcap_path: Path,
    display_filter: str | None = None,
    limit: int = 200,
    offset: int = 0,
    conf_prefs: dict[str, str] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Ultra-fast frame slicing using persistent sharkd daemon (falls back to tshark if unavailable)."""
    if not sharkd_pool.is_available():
        return query_filtered_packets(pcap_path, display_filter, limit, offset)
    clean_filter = (display_filter or "").strip()
    try:
        sess = sharkd_pool.get_session(pcap_path, profile=profile, conf_prefs=conf_prefs)
        if clean_filter:
            chk = sess.check(clean_filter)
            if not chk["valid"]:
                return {"error": chk["error"], "filter": clean_filter, "total": 0, "items": [], "engine": "sharkd"}
        raw_frames = sess.frames(display_filter=clean_filter or None, skip=offset, limit=limit)
        total = int(sess.status_cache.get("frames", len(raw_frames))) if not clean_filter else (offset + len(raw_frames))
        items: list[dict[str, Any]] = []
        for f in raw_frames:
            cols = f.get("c", [])
            if len(cols) < 7:
                cols = cols + [""] * (7 - len(cols))
            num = int(f.get("num", cols[0] or 0))
            proto = str(cols[4] or "Other")
            info = str(cols[6] or "")
            items.append({
                "frame_number": num,
                "time_relative": float(cols[1]) if str(cols[1]).replace(".", "", 1).isdigit() else 0.0,
                "src": str(cols[2] or "—"),
                "dst": str(cols[3] or "—"),
                "src_port": None,
                "dst_port": None,
                "tcp_flags": None,
                "tcp_stream": None,
                "udp_stream": None,
                "protocol": proto,
                "length": int(cols[5]) if str(cols[5]).isdigit() else 0,
                "info": info,
                "bg": f.get("bg"),
                "fg": f.get("fg"),
                "color_rule": _packet_color_rule(proto, "", info),
            })
        return {
            "error": None,
            "filter": clean_filter,
            "total": total,
            "offset": offset,
            "limit": limit,
            "engine": "sharkd",
            "items": items,
        }
    except SharkdError as exc:
        return {"error": str(exc), "filter": clean_filter, "total": 0, "items": [], "engine": "sharkd"}


def sharkd_dissect_frame(
    pcap_path: Path,
    frame_number: int,
    include_bytes: bool = True,
    conf_prefs: dict[str, str] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Dissect a frame via persistent sharkd returning exact byte offsets for 3-pane sync."""
    if not sharkd_pool.is_available():
        return dissect_frame(pcap_path, frame_number)
    sess = sharkd_pool.get_session(pcap_path, profile=profile, conf_prefs=conf_prefs)
    raw = sess.frame(frame_number, proto=True, include_bytes=include_bytes)
    tree = raw.get("tree", []) or []
    layers: list[dict[str, Any]] = []
    for top in tree:
        h = top.get("h")
        layers.append({
            "name": top.get("l", ""),
            "field_name": top.get("fn"),
            "byte_offset": h[0] if isinstance(h, list) and len(h) >= 2 else None,
            "byte_length": h[1] if isinstance(h, list) and len(h) >= 2 else None,
            "fields": [
                field
                for child in (top.get("n", []) or [])
                for field in _flatten_sharkd_tree_node(child, 0)
            ],
        })
    b64 = raw.get("bytes", "") if include_bytes else ""
    hex_lines = _base64_to_hex_lines(b64)
    return {
        "frame_number": frame_number,
        "engine": "sharkd",
        "layers": layers,
        "raw_hex_text": "\n".join(f"{l['offset']}  {l['hex']:<47}  {l['ascii']}" for l in hex_lines),
        "hex_lines": hex_lines,
        "followers": raw.get("followers", []),
        "bytes_base64": b64 if include_bytes else None,
    }


def _run_tshark(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str]:
    """Run tshark; transparently decompress .pcapng.zst captures into a temp file when referenced via -r."""
    import tempfile
    from backend.storage_manager import decompress_zst_temp

    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    final_args = list(args)
    try:
        if "-r" in final_args:
            r_idx = final_args.index("-r")
            if r_idx + 1 < len(final_args):
                target = Path(final_args[r_idx + 1])
                if target.suffix == ".zst" and target.is_file():
                    tmp_dir = tempfile.TemporaryDirectory(prefix="ns_zst_")
                    decompressed = decompress_zst_temp(target, Path(tmp_dir.name))
                    final_args[r_idx + 1] = str(decompressed)
        cmd = [_tshark_bin(), "-n", *final_args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


def _packet_color_rule(protocol: str, tcp_flags: str, info: str) -> str:
    """Wireshark-inspired packet coloring rule identifier."""
    p = (protocol or "").upper()
    fl = tcp_flags or ""
    inf = (info or "").upper()
    if "R" in fl or "RST" in inf or "MALFORMED" in inf or "RETRANSMISSION" in inf:
        return "bad_tcp"
    if ("S" in fl and "A" not in fl) or ("[SYN]" in inf and "ACK" not in inf):
        return "syn"
    if "HTTP" in p:
        return "http"
    if "TLS" in p or "SSL" in p or "QUIC" in p:
        return "tls"
    if "DNS" in p or "MDNS" in p:
        return "dns"
    if "ICMP" in p:
        return "icmp"
    if "ARP" in p:
        return "arp"
    if "UDP" in p:
        return "udp"
    if "TCP" in p:
        return "tcp"
    return "default"


def query_filtered_packets(
    pcap_path: Path,
    display_filter: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> dict[str, Any]:
    """Query packets using real Wireshark display filter syntax (-Y)."""
    fields = [
        "frame.number",
        "frame.time_relative",
        "frame.time_epoch",
        "ip.src",
        "ipv6.src",
        "arp.src.proto_ipv4",
        "ip.dst",
        "ipv6.dst",
        "arp.dst.proto_ipv4",
        "tcp.srcport",
        "udp.srcport",
        "tcp.dstport",
        "udp.dstport",
        "tcp.flags.str",
        "tcp.stream",
        "udp.stream",
        "_ws.col.Protocol",
        "frame.len",
        "_ws.col.Info",
    ]
    args = ["-r", str(pcap_path)]
    clean_filter = (display_filter or "").strip()
    if clean_filter:
        args.extend(["-Y", clean_filter])
    args.extend([
        "-T", "fields",
        "-E", f"separator={TSHARK_FIELD_SEPARATOR}",
        "-E", "quote=n",
        "-E", "occurrence=f",
    ])
    for f in fields:
        args.extend(["-e", f])

    proc = _run_tshark(args, timeout=25)
    if proc.returncode != 0:
        err_msg = (proc.stderr or "Invalid display filter").strip().splitlines()
        return {
            "error": err_msg[0] if err_msg else "Invalid display filter",
            "filter": clean_filter,
            "total": 0,
            "items": [],
        }

    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    total = len(lines)
    sliced = lines[offset : offset + limit]
    items: list[dict[str, Any]] = []
    for ln in sliced:
        parts = ln.split(TSHARK_FIELD_SEPARATOR)
        if len(parts) < len(fields):
            parts.extend([""] * (len(fields) - len(parts)))
        (
            fnum,
            trel,
            tepoch,
            ip_src,
            ip6_src,
            arp_src,
            ip_dst,
            ip6_dst,
            arp_dst,
            tcp_sp,
            udp_sp,
            tcp_dp,
            udp_dp,
            flags_raw,
            tcp_stream,
            udp_stream,
            col_proto,
            flen,
            info,
        ) = parts[: len(fields)]
        flags = normalize_tshark_tcp_flags(flags_raw)
        items.append({
            "frame_number": int(fnum) if fnum.isdigit() else 0,
            "time_relative": float(trel) if trel else 0.0,
            "time_epoch": float(tepoch) if tepoch else 0.0,
            "src": ip_src or ip6_src or arp_src or "—",
            "dst": ip_dst or ip6_dst or arp_dst or "—",
            "src_port": int(tcp_sp or udp_sp) if (tcp_sp or udp_sp).isdigit() else None,
            "dst_port": int(tcp_dp or udp_dp) if (tcp_dp or udp_dp).isdigit() else None,
            "tcp_flags": flags or None,
            "tcp_stream": int(tcp_stream) if tcp_stream.isdigit() else None,
            "udp_stream": int(udp_stream) if udp_stream.isdigit() else None,
            "protocol": col_proto or "Other",
            "length": int(flen) if flen.isdigit() else 0,
            "info": info or "",
            "color_rule": _packet_color_rule(col_proto, flags, info),
        })

    return {
        "error": None,
        "filter": clean_filter,
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": items,
    }


def _parse_dissection_tree(text: str) -> list[dict[str, Any]]:
    """Parse `tshark -V` verbose output into a hierarchical collapsible layer tree."""
    layers: list[dict[str, Any]] = []
    current_layer: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if indent == 0:
            current_layer = {"name": stripped, "fields": []}
            layers.append(current_layer)
        elif current_layer is not None:
            depth = max(0, (indent // 4) - 1)
            current_layer["fields"].append({"text": stripped, "depth": depth})
    return layers


def dissect_frame(pcap_path: Path, frame_number: int) -> dict[str, Any]:
    """Return full Wireshark protocol dissection tree (-V) and raw hex/ASCII dump (-x) for a frame."""
    if frame_number < 1:
        raise ValueError("Frame number must be >= 1.")
    flt = f"frame.number == {int(frame_number)}"
    v_proc = _run_tshark(["-r", str(pcap_path), "-Y", flt, "-V"], timeout=15)
    if v_proc.returncode != 0 or not v_proc.stdout.strip():
        raise LookupError(f"Frame #{frame_number} not found in capture.")
    x_proc = _run_tshark(["-r", str(pcap_path), "-Y", flt, "-x"], timeout=15)

    hex_lines: list[dict[str, str]] = []
    for line in x_proc.stdout.splitlines():
        m = re.match(r"^([0-9a-fA-F]{4})\s+((?:[0-9a-fA-F]{2}\s+)+)\s*(.*)$", line)
        if m:
            hex_lines.append({
                "offset": m.group(1),
                "hex": m.group(2).strip(),
                "ascii": m.group(3),
            })

    return {
        "frame_number": frame_number,
        "layers": _parse_dissection_tree(v_proc.stdout),
        "raw_hex_text": x_proc.stdout.strip(),
        "hex_lines": hex_lines,
    }


def follow_stream(
    pcap_path: Path,
    proto: str = "tcp",
    stream_id: int = 0,
    mode: str = "ascii",
) -> dict[str, Any]:
    """Reconstruct a Wireshark Follow Stream (client <-> server conversation)."""
    p = proto.lower().strip()
    m = mode.lower().strip()
    if p not in ALLOWED_FOLLOW_PROTOS:
        raise ValueError(f"Unsupported stream protocol '{proto}'. Choose: {sorted(ALLOWED_FOLLOW_PROTOS)}")
    if m not in ALLOWED_FOLLOW_MODES:
        raise ValueError(f"Unsupported mode '{mode}'. Choose: ascii | hex")
    if stream_id < 0:
        raise ValueError("Stream ID must be >= 0.")

    # Map tls to tcp stream when TLS keys aren't provided (still shows exact handshake/records)
    z_proto = "tcp" if p == "tls" else p
    proc = _run_tshark(["-r", str(pcap_path), "-q", "-z", f"follow,{z_proto},{m},{int(stream_id)}"], timeout=20)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "Failed to reconstruct stream").strip())

    lines = proc.stdout.splitlines()
    node0 = ""
    node1 = ""
    flt = f"{z_proto}.stream eq {stream_id}"
    chunks: list[dict[str, Any]] = []

    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("Filter:"):
            flt = ln.split(":", 1)[1].strip()
        elif ln.startswith("Node 0:"):
            node0 = ln.split(":", 1)[1].strip()
        elif ln.startswith("Node 1:"):
            node1 = ln.split(":", 1)[1].strip()
        elif m == "hex" and re.match(r"^\t?[0-9a-fA-F]{8}\s+", ln):
            direction = "server" if ln.startswith("\t") else "client"
            hex_lines: list[str] = []
            while i < len(lines) and not lines[i].startswith("===="):
                cur = lines[i]
                if not re.match(r"^\t?[0-9a-fA-F]{8}\s+", cur):
                    break
                cur_dir = "server" if cur.startswith("\t") else "client"
                if cur_dir != direction:
                    break
                hex_lines.append(cur.lstrip("\t"))
                i += 1
            chunks.append({
                "direction": direction,
                "bytes": len(hex_lines) * 16,
                "content": "\n".join(hex_lines),
            })
            continue
        elif m == "ascii" and re.match(r"^\t?\d+$", ln):
            direction = "server" if ln.startswith("\t") else "client"
            byte_len = int(ln.strip())
            i += 1
            payload_lines: list[str] = []
            while i < len(lines) and not re.match(r"^\t?\d+$", lines[i]) and not lines[i].startswith("===="):
                payload_lines.append(lines[i].lstrip("\t") if direction == "server" else lines[i])
                i += 1
            chunks.append({
                "direction": direction,
                "bytes": byte_len,
                "content": "\n".join(payload_lines),
            })
            continue
        i += 1

    return {
        "protocol": p,
        "mode": m,
        "stream_id": stream_id,
        "filter": flt,
        "node0": node0,
        "node1": node1,
        "chunk_count": len(chunks),
        "chunks": chunks[:200],
    }


def get_expert_info(pcap_path: Path) -> dict[str, Any]:
    """Extract Wireshark Expert Info (Errors, Warns, Notes, Chats)."""
    proc = _run_tshark(["-r", str(pcap_path), "-q", "-z", "expert"], timeout=20)
    sections: dict[str, list[dict[str, Any]]] = {"Errors": [], "Warns": [], "Notes": [], "Chats": []}
    current: str | None = None

    for line in proc.stdout.splitlines():
        s = line.strip()
        m_hdr = re.match(r"^(Errors|Warns|Notes|Chats)\s*\((\d+)\)", s)
        if m_hdr:
            current = m_hdr.group(1)
            continue
        if not current or not s or s.startswith("===") or s.startswith("Frequency"):
            continue
        m_row = re.match(r"^\s*(\d+)\s+(\S+)\s+(\S+)\s+(.+)$", line)
        if m_row:
            sections[current].append({
                "frequency": int(m_row.group(1)),
                "group": m_row.group(2),
                "protocol": m_row.group(3),
                "summary": m_row.group(4).strip(),
            })

    return {
        "counts": {k: sum(item["frequency"] for item in v) for k, v in sections.items()},
        "sections": sections,
    }


def get_protocol_hierarchy(pcap_path: Path) -> list[dict[str, Any]]:
    """Extract Wireshark Protocol Hierarchy Statistics tree (`io,phs`)."""
    proc = _run_tshark(["-r", str(pcap_path), "-q", "-z", "io,phs"], timeout=20)
    nodes: list[dict[str, Any]] = []
    root_frames = 0

    for line in proc.stdout.splitlines():
        m = re.match(r"^(\s*)(\S+)\s+frames:(\d+)\s+bytes:(\d+)", line)
        if not m:
            continue
        indent = len(m.group(1))
        proto = m.group(2)
        frames = int(m.group(3))
        nbytes = int(m.group(4))
        if root_frames == 0:
            root_frames = max(frames, 1)
        nodes.append({
            "protocol": proto,
            "depth": indent // 2,
            "frames": frames,
            "bytes": nbytes,
            "pct": round((frames / root_frames) * 100.0, 1),
        })
    return nodes


def get_conversations(pcap_path: Path, proto: str = "tcp") -> list[dict[str, Any]]:
    """Extract Wireshark Conversations table (`conv,ip|ipv6|tcp|udp`)."""
    p = proto.lower().strip()
    if p not in ALLOWED_CONV_PROTOS:
        raise ValueError(f"Unsupported conversation protocol '{proto}'.")
    proc = _run_tshark(["-r", str(pcap_path), "-q", "-z", f"conv,{p}"], timeout=20)
    rows: list[dict[str, Any]] = []
    pattern = re.compile(
        r"^(\S+)\s+<->\s+(\S+)\s+(\d+)\s+([\d,]+)\s*\w*\s+(\d+)\s+([\d,]+)\s*\w*\s+(\d+)\s+([\d,]+)\s*\w*\s+([\d.]+)\s+([\d.]+)"
    )
    for line in proc.stdout.splitlines():
        m = pattern.match(line.strip())
        if m:
            rows.append({
                "src": m.group(1),
                "dst": m.group(2),
                "frames_in": int(m.group(3)),
                "bytes_in": int(m.group(4).replace(",", "")),
                "frames_out": int(m.group(5)),
                "bytes_out": int(m.group(6).replace(",", "")),
                "total_frames": int(m.group(7)),
                "total_bytes": int(m.group(8).replace(",", "")),
                "rel_start": float(m.group(9)),
                "duration": float(m.group(10)),
            })
    rows.sort(key=lambda r: r["total_bytes"], reverse=True)
    return rows[:150]


def get_endpoints(pcap_path: Path, proto: str = "ip") -> list[dict[str, Any]]:
    """Extract Wireshark Endpoints table (`endpoints,ip|ipv6|tcp|udp`)."""
    p = proto.lower().strip()
    if p not in ALLOWED_CONV_PROTOS:
        raise ValueError(f"Unsupported endpoint protocol '{proto}'.")
    proc = _run_tshark(["-r", str(pcap_path), "-q", "-z", f"endpoints,{p}"], timeout=20)
    rows: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        s = line.strip()
        if not s or s.startswith("===") or s.startswith("Filter") or s.startswith("Packets") or "Endpoints" in s:
            continue
        parts = s.split()
        # Expected: address packets bytes tx_packets tx_bytes rx_packets rx_bytes (with optional unit suffixes skipped)
        if len(parts) >= 7:
            addr = parts[0]
            nums = [int(tok.replace(",", "")) for tok in parts[1:] if re.match(r"^[\d,]+$", tok)]
            if len(nums) >= 6:
                rows.append({
                    "address": addr,
                    "packets": nums[0],
                    "bytes": nums[1],
                    "tx_packets": nums[2],
                    "tx_bytes": nums[3],
                    "rx_packets": nums[4],
                    "rx_bytes": nums[5],
                })
    rows.sort(key=lambda r: r["bytes"], reverse=True)
    return rows[:150]


def extract_app_objects(pcap_path: Path) -> dict[str, Any]:
    """Extract HTTP requests, TLS SNI server names, and DNS queries for rapid threat hunting."""
    # HTTP
    http_proc = _run_tshark([
        "-r", str(pcap_path),
        "-Y", "http.request",
        "-T", "fields", "-E", f"separator={TSHARK_FIELD_SEPARATOR}", "-E", "quote=n",
        "-e", "frame.number", "-e", "ip.src", "-e", "http.host",
        "-e", "http.request.method", "-e", "http.request.uri", "-e", "http.user_agent",
    ], timeout=15)
    http_reqs = []
    for ln in http_proc.stdout.splitlines()[:100]:
        p = ln.split(TSHARK_FIELD_SEPARATOR)
        if len(p) >= 5:
            http_reqs.append({
                "frame_number": int(p[0]) if p[0].isdigit() else 0,
                "src_ip": p[1],
                "host": p[2],
                "method": p[3],
                "uri": p[4],
                "user_agent": p[5] if len(p) > 5 else "",
            })

    # TLS SNI
    tls_proc = _run_tshark([
        "-r", str(pcap_path),
        "-Y", "tls.handshake.extensions_server_name",
        "-T", "fields", "-E", f"separator={TSHARK_FIELD_SEPARATOR}", "-E", "quote=n",
        "-e", "tls.handshake.extensions_server_name",
    ], timeout=15)
    sni_counts = Counter(ln.strip() for ln in tls_proc.stdout.splitlines() if ln.strip())

    # DNS Queries
    dns_proc = _run_tshark([
        "-r", str(pcap_path),
        "-Y", "dns.qry.name",
        "-T", "fields", "-E", f"separator={TSHARK_FIELD_SEPARATOR}", "-E", "quote=n",
        "-e", "frame.number", "-e", "ip.src", "-e", "dns.qry.name", "-e", "dns.qry.type", "-e", "dns.flags.rcode",
    ], timeout=15)
    dns_rows = []
    for ln in dns_proc.stdout.splitlines()[:150]:
        p = ln.split(TSHARK_FIELD_SEPARATOR)
        if len(p) >= 3 and p[2].strip():
            dns_rows.append({
                "frame_number": int(p[0]) if p[0].isdigit() else 0,
                "src_ip": p[1],
                "query": p[2],
                "qtype": p[3] if len(p) > 3 else "",
                "rcode": int(p[4]) if len(p) > 4 and p[4].isdigit() else None,
            })

    return {
        "http_requests": http_reqs,
        "tls_sni": [{"server_name": k, "count": v} for k, v in sni_counts.most_common(50)],
        "dns_queries": dns_rows,
    }
