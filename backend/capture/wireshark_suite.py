"""Comprehensive Wireshark 4.x companion utility, stats, decryption, and export suite."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.capture.wireshark_engine import _run_tshark, resolve_session_pcap
from backend.config import settings

CLI_UTILITIES = [
    "tshark",
    "dumpcap",
    "sharkd",
    "rawshark",
    "editcap",
    "mergecap",
    "reordercap",
    "capinfos",
    "captype",
    "text2pcap",
    "mmdbresolve",
]

STAT_MODULES: dict[str, dict[str, str]] = {
    "dhcp": {"tap": "dhcp,stat", "label": "DHCP (BOOTP) Statistics", "category": "Network"},
    "smb2_srt": {"tap": "smb2,srt", "label": "SMB2 Service Response Time", "category": "Enterprise"},
    "f5_tmm": {"tap": "f5_tmm_dist,tree", "label": "F5 TMM Distribution", "category": "Enterprise"},
    "f5_virt": {"tap": "f5_virt_dist,tree", "label": "F5 Virtual Server Distribution", "category": "Enterprise"},
    "sip": {"tap": "sip,stat", "label": "SIP Call / Response Stats", "category": "VoIP & Telephony"},
    "rtp": {"tap": "rtp,streams", "label": "RTP Stream Summary", "category": "VoIP & Telephony"},
    "gsm_a": {"tap": "gsm_a", "label": "GSM A-Interface Stats", "category": "Cellular & Telecom"},
    "gsm_map": {"tap": "gsm_map,operation", "label": "GSM MAP Operations", "category": "Cellular & Telecom"},
    "isup": {"tap": "isup_msg,tree", "label": "ISUP Message Tree", "category": "Cellular & Telecom"},
    "rlc_3gpp": {"tap": "rlc-3gpp,stat", "label": "3GPP Uu RLC Statistics", "category": "Cellular & Telecom"},
    "wlan_conv": {"tap": "conv,wlan", "label": "WLAN Conversations", "category": "Wireless & BT"},
    "wlan_ep": {"tap": "endpoints,wlan", "label": "WLAN Endpoints", "category": "Wireless & BT"},
    "bt_att": {"tap": "endpoints,bluetooth", "label": "Bluetooth Endpoints", "category": "Wireless & BT"},
}

DEFAULT_COLORING_RULES_JSONC = """// NetSentinel Packet Coloring Rules (JSONC format)
// Rules are evaluated top-to-bottom; first matching rule wins.
[
  {
    "name": "Bad TCP / Reset",
    "filter": "tcp.flags.reset == 1 || tcp.analysis.retransmission",
    "bg": "rgba(244, 63, 94, 0.18)",
    "fg": "#ffe4e6",
    "border": "#f43f5e",
    "enabled": true
  },
  {
    "name": "TCP SYN Scan / Handshake",
    "filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0",
    "bg": "rgba(251, 191, 36, 0.13)",
    "fg": "#fef3c7",
    "border": "#fbbf24",
    "enabled": true
  },
  {
    "name": "HTTP Traffic",
    "filter": "http",
    "bg": "rgba(16, 185, 129, 0.10)",
    "fg": "#d1fae5",
    "border": "#34d399",
    "enabled": true
  },
  {
    "name": "TLS / QUIC Encrypted",
    "filter": "tls || quic",
    "bg": "rgba(139, 92, 246, 0.10)",
    "fg": "#ede9fe",
    "border": "#a78bfa",
    "enabled": true
  },
  {
    "name": "DNS Queries & Responses",
    "filter": "dns",
    "bg": "rgba(14, 165, 233, 0.10)",
    "fg": "#e0f2fe",
    "border": "#38bdf8",
    "enabled": true
  },
  {
    "name": "ICMP Control",
    "filter": "icmp || icmpv6",
    "bg": "rgba(234, 179, 8, 0.10)",
    "fg": "#fef9c3",
    "border": "#facc15",
    "enabled": true
  },
  {
    "name": "ARP Discovery",
    "filter": "arp",
    "bg": "rgba(100, 116, 139, 0.22)",
    "fg": "#e2e8f0",
    "border": "#94a3b8",
    "enabled": true
  }
]
"""

DEFAULT_THEME_JSONC = """// NetSentinel Custom JSONC Theme
{
  "name": "NetSentinel Cyber Dark",
  "mode": "dark",
  "accent": "#22d3ee",
  "surface": "#0b101d",
  "background": "#090d16",
  "contrast": 1.0,
  "colorblindSafe": false,
  "iconScale": 1.0
}
"""


def strip_jsonc_comments(text: str) -> str:
    """Safely strip // and /* */ comments outside JSON strings."""
    out = re.sub(r'("([^"\\]|\\.)*")|(/\*[\s\S]*?\*/|//[^\n]*)', lambda m: m.group(1) if m.group(1) else "", text)
    return out


def parse_jsonc(text: str) -> Any:
    return json.loads(strip_jsonc_comments(text))


def get_coloring_rules_file() -> Path:
    path = settings.config_path / "coloring_rules.jsonc"
    if not path.exists():
        path.write_text(DEFAULT_COLORING_RULES_JSONC, encoding="utf-8")
    return path


def get_theme_file() -> Path:
    path = settings.config_path / "theme.jsonc"
    if not path.exists():
        path.write_text(DEFAULT_THEME_JSONC, encoding="utf-8")
    return path


def get_cli_inventory() -> dict[str, Any]:
    """Check presence and versions of all 11 Wireshark companion CLI utilities."""
    tools: list[dict[str, Any]] = []
    for name in CLI_UTILITIES:
        resolved = shutil.which(name)
        version = None
        if resolved:
            try:
                proc = subprocess.run([resolved, "--version"], capture_output=True, text=True, timeout=4, check=False)
                first = (proc.stdout or proc.stderr or "").splitlines()
                version = first[0].strip()[:120] if first else None
            except Exception:
                version = "available"
        tools.append({"name": name, "available": bool(resolved), "path": resolved, "version": version})

    # Detect MaxMind GeoIP DBs
    mmdb_files = find_mmdb_files()
    return {
        "utilities": tools,
        "available_count": sum(1 for t in tools if t["available"]),
        "total_count": len(tools),
        "geoip_databases": mmdb_files,
        "geoip_ready": bool(mmdb_files and shutil.which("mmdbresolve")),
        "platform_notes": {
            "windows_npcap_etwdump": "Windows live capture uses Npcap and optional etwdump provider when running on Windows.",
            "linux_process_attribution": "Host socket-to-PID mapping uses local /proc/net & ss/psutil when accessible.",
            "rtp_audio_playback": "RTP stream metrics and telephony tables run natively via tshark; raw live audio playback requires desktop Qt/audio output.",
            "lua_debugger": "Lua dissector scripts execute & validate via `tshark -X lua_script:...`; interactive breakpoint stepping requires a desktop Lua DAP debugger.",
        },
    }


def find_mmdb_files() -> list[str]:
    found: list[str] = []
    if settings.geoip_db_path:
        p = Path(settings.geoip_db_path)
        if p.is_file():
            found.append(str(p))
        elif p.is_dir():
            found.extend(str(f) for f in p.glob("*.mmdb"))
    for d in (Path("/usr/share/GeoIP"), Path("/var/lib/GeoIP"), settings.config_path / "geoip"):
        if d.is_dir():
            found.extend(str(f) for f in d.glob("*.mmdb"))
    return sorted(set(found))


def run_mmdbresolve(ips: list[str]) -> dict[str, Any]:
    """Run Wireshark's mmdbresolve CLI against local MaxMind .mmdb databases."""
    bin_path = shutil.which("mmdbresolve")
    dbs = find_mmdb_files()
    if not bin_path:
        return {"ready": False, "message": "mmdbresolve binary not found on PATH.", "results": []}
    if not dbs:
        return {
            "ready": False,
            "message": (
                "No MaxMind .mmdb database found. Drop GeoLite2-City.mmdb / GeoLite2-ASN.mmdb into "
                f"{settings.config_path / 'geoip'} or set GEOIP_DB_PATH in .env."
            ),
            "results": [],
        }
    clean_ips = [ip.strip() for ip in ips if re.match(r"^[0-9a-fA-F.:]+$", ip.strip())][:25]
    if not clean_ips:
        return {"ready": True, "message": "No valid IP addresses provided.", "results": []}
    cmd = [bin_path]
    for db in dbs[:4]:
        cmd.extend(["-f", db])
    proc = subprocess.run(cmd, input="\n".join(clean_ips) + "\n", capture_output=True, text=True, timeout=8, check=False)
    return {
        "ready": True,
        "databases": dbs,
        "raw_output": (proc.stdout or "").strip(),
        "stderr": (proc.stderr or "").strip(),
    }


def get_host_process_map() -> list[dict[str, Any]]:
    """Map active local TCP/UDP sockets to owning process PID/name using ss/proc (passive)."""
    results: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(
            ["ss", "-tunp"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in proc.stdout.splitlines()[1:80]:
            parts = line.split()
            if len(parts) < 6:
                continue
            proto, state, local_addr, peer_addr = parts[0], parts[1], parts[4], parts[5]
            proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""
            m_name = re.search(r'"([^"]+)",pid=(\d+)', proc_info)
            results.append({
                "protocol": proto.upper(),
                "state": state,
                "local": local_addr,
                "peer": peer_addr,
                "process": m_name.group(1) if m_name else "restricted/kernel",
                "pid": int(m_name.group(2)) if m_name else None,
            })
    except Exception as exc:
        return [{"error": str(exc)}]
    return results


def run_capinfos(pcap_path: Path) -> dict[str, Any]:
    capinfos = shutil.which("capinfos")
    captype = shutil.which("captype")
    if not capinfos:
        raise RuntimeError("capinfos binary not found.")
    p1 = subprocess.run([capinfos, str(pcap_path)], capture_output=True, text=True, timeout=15, check=False)
    fields: dict[str, str] = {}
    for line in p1.stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    ctype = ""
    if captype:
        p2 = subprocess.run([captype, str(pcap_path)], capture_output=True, text=True, timeout=10, check=False)
        ctype = (p2.stdout or "").strip()
    return {"file": pcap_path.name, "captype": ctype, "metadata": fields, "raw": p1.stdout.strip()}


def run_editcap(
    pcap_path: Path,
    operation: str,
    param: str = "",
) -> tuple[Path, str]:
    """Safely run editcap (strip_comments, dedup, time_shift, slice, split_packets)."""
    editcap = shutil.which("editcap")
    if not editcap:
        raise RuntimeError("editcap binary not found.")
    out_name = f"edited_{operation}_{uuid.uuid4().hex[:6]}.pcapng"
    out_path = (settings.upload_path / out_name).resolve()

    if operation == "strip_metadata":
        # Strip capture comments & process metadata blocks by outputting clean pcap format
        out_name = f"stripped_{uuid.uuid4().hex[:6]}.pcap"
        out_path = (settings.upload_path / out_name).resolve()
        cmd = [editcap, "-F", "pcap", str(pcap_path), str(out_path)]
    elif operation == "dedup":
        cmd = [editcap, "-D", param.strip() if param.strip().isdigit() else "5", str(pcap_path), str(out_path)]
    elif operation == "time_shift":
        shift = float(param) if param else 0.0
        cmd = [editcap, "-t", str(shift), str(pcap_path), str(out_path)]
    elif operation == "slice":
        # Expect "start-end" e.g. "1-100"
        if not re.match(r"^\d+-\d+$", param.strip()):
            raise ValueError("Slice parameter must be 'start-end' (e.g. '1-100').")
        cmd = [editcap, "-r", str(pcap_path), str(out_path), param.strip()]
    elif operation == "compress_gz":
        out_name = f"compressed_{uuid.uuid4().hex[:6]}.pcapng.gz"
        out_path = (settings.upload_path / out_name).resolve()
        cmd = [editcap, "--compress", "gzip", str(pcap_path), str(out_path)]
    else:
        raise ValueError("Unsupported editcap operation. Use: strip_metadata | dedup | time_shift | slice | compress_gz")

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0 or not out_path.is_file():
        raise RuntimeError((proc.stderr or proc.stdout or "editcap failed").strip())
    return out_path, out_name


def run_mergecap(pcap_paths: list[Path]) -> tuple[Path, str]:
    mergecap = shutil.which("mergecap")
    if not mergecap:
        raise RuntimeError("mergecap binary not found.")
    if len(pcap_paths) < 2:
        raise ValueError("Select at least 2 capture files to merge.")
    out_name = f"merged_{uuid.uuid4().hex[:6]}.pcapng"
    out_path = (settings.upload_path / out_name).resolve()
    cmd = [mergecap, "-w", str(out_path), *[str(p) for p in pcap_paths]]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0 or not out_path.is_file():
        raise RuntimeError((proc.stderr or "mergecap failed").strip())
    return out_path, out_name


def run_reordercap(pcap_path: Path) -> tuple[Path, str]:
    reordercap = shutil.which("reordercap")
    if not reordercap:
        raise RuntimeError("reordercap binary not found.")
    out_name = f"reordered_{uuid.uuid4().hex[:6]}.pcapng"
    out_path = (settings.upload_path / out_name).resolve()
    proc = subprocess.run([reordercap, str(pcap_path), str(out_path)], capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0 or not out_path.is_file():
        raise RuntimeError((proc.stderr or "reordercap failed").strip())
    return out_path, out_name


def run_text2pcap(hex_dump_text: str, dummy_proto: str = "eth") -> tuple[Path, str]:
    text2pcap = shutil.which("text2pcap")
    if not text2pcap:
        raise RuntimeError("text2pcap binary not found.")
    if not hex_dump_text.strip():
        raise ValueError("Hex dump text cannot be empty.")
    out_name = f"text2pcap_{uuid.uuid4().hex[:6]}.pcapng"
    out_path = (settings.upload_path / out_name).resolve()
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tmp:
        tmp.write(hex_dump_text)
        tmp_path = Path(tmp.name)
    try:
        cmd = [text2pcap]
        if dummy_proto == "ipv4":
            cmd.extend(["-e", "0x0800"])
        elif dummy_proto == "tcp":
            cmd.extend(["-T", "12345,80"])
        elif dummy_proto == "udp":
            cmd.extend(["-u", "12345,53"])
        cmd.extend([str(tmp_path), str(out_path)])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        if proc.returncode != 0 or not out_path.is_file():
            raise RuntimeError((proc.stderr or proc.stdout or "text2pcap failed").strip())
        return out_path, out_name
    finally:
        tmp_path.unlink(missing_ok=True)


def get_io_graph(
    pcap_path: Path,
    interval: float = 1.0,
    display_filter: str = "",
    sma_window: int = 3,
    ewma_alpha: float = 0.35,
) -> dict[str, Any]:
    """Compute Wireshark I/O Graph (`io,stat`) enriched with SMA & EWMA moving averages."""
    iv = max(0.1, min(float(interval), 60.0))
    stat_expr = f"io,stat,{iv}"
    if display_filter.strip():
        stat_expr += f",{display_filter.strip()}"
    proc = _run_tshark(["-r", str(pcap_path), "-q", "-z", stat_expr], timeout=20)
    points: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        m = re.match(r"^\|\s*([\d.]+)\s*<>\s*([\d.]+|Dur)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|", line)
        if m:
            frames = int(m.group(3))
            nbytes = int(m.group(4))
            points.append({
                "time": float(m.group(1)),
                "frames": frames,
                "bytes": nbytes,
            })

    # Compute SMA and EWMA
    win = max(2, min(int(sma_window), 15))
    alpha = max(0.05, min(float(ewma_alpha), 0.95))
    ewma_val: float | None = None
    for idx, pt in enumerate(points):
        slice_vals = [p["frames"] for p in points[max(0, idx - win + 1) : idx + 1]]
        pt["sma"] = round(sum(slice_vals) / len(slice_vals), 2)
        ewma_val = pt["frames"] if ewma_val is None else alpha * pt["frames"] + (1 - alpha) * ewma_val
        pt["ewma"] = round(ewma_val, 2)

    return {
        "interval": iv,
        "filter": display_filter,
        "sma_window": win,
        "ewma_alpha": alpha,
        "points": points[:300],
    }


def get_scatter_and_tcp_graph(pcap_path: Path, stream_id: int | None = None) -> dict[str, Any]:
    """Return scatter plot points (length/delta vs time) and TCP Stream Graph points."""
    args = [
        "-r", str(pcap_path),
        "-T", "fields", "-E", "separator=\t", "-E", "quote=n",
        "-e", "frame.number", "-e", "frame.time_relative", "-e", "frame.time_delta",
        "-e", "frame.len", "-e", "_ws.col.Protocol", "-e", "tcp.seq", "-e", "tcp.ack",
        "-e", "tcp.window_size_value", "-e", "tcp.analysis.ack_rtt",
    ]
    if stream_id is not None:
        args.extend(["-Y", f"tcp.stream == {int(stream_id)}"])
    proc = _run_tshark(args, timeout=20)
    scatter: list[dict[str, Any]] = []
    tcp_graph: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines()[:400]:
        p = line.split("\t")
        if len(p) < 5:
            continue
        trel = float(p[1]) if p[1] else 0.0
        delta_ms = round((float(p[2]) if p[2] else 0.0) * 1000.0, 3)
        flen = int(p[3]) if p[3].isdigit() else 0
        scatter.append({
            "frame": int(p[0]) if p[0].isdigit() else 0,
            "time": round(trel, 4),
            "length": flen,
            "delta_ms": delta_ms,
            "protocol": p[4],
        })
        if len(p) >= 9 and p[5]:
            tcp_graph.append({
                "time": round(trel, 4),
                "seq": int(p[5]) if p[5].isdigit() else 0,
                "ack": int(p[6]) if p[6].isdigit() else 0,
                "window": int(p[7]) if p[7].isdigit() else 0,
                "rtt_ms": round(float(p[8]) * 1000.0, 3) if p[8] else None,
            })
    return {"scatter": scatter, "tcp_graph": tcp_graph}


def get_stat_module(pcap_path: Path, module_key: str) -> dict[str, Any]:
    """Run a verified TShark -z statistical tap."""
    meta = STAT_MODULES.get(module_key)
    if not meta:
        raise ValueError(f"Unknown stat module '{module_key}'.")
    proc = _run_tshark(["-r", str(pcap_path), "-q", "-z", meta["tap"]], timeout=20)
    return {
        "module": module_key,
        "label": meta["label"],
        "category": meta["category"],
        "tap": meta["tap"],
        "raw": (proc.stdout or "").strip() or "No matching protocol frames found in this capture.",
        "stderr": (proc.stderr or "").strip(),
    }


def build_packet_diagram(layers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build visual header field boxes (Packet Diagram pane) from dissection layers."""
    diagram: list[dict[str, Any]] = []
    for layer in layers[:5]:
        title = layer["name"].split(",", 1)[0]
        fields = []
        for f in layer.get("fields", [])[:12]:
            txt = f["text"]
            if ":" in txt:
                k, v = txt.split(":", 1)
                fields.append({"name": k.strip()[:28], "value": v.strip()[:42]})
            elif len(txt) < 60:
                fields.append({"name": "Field", "value": txt[:42]})
        if fields:
            diagram.append({"layer": title, "fields": fields[:10]})
    return diagram


def find_packets(
    pcap_path: Path,
    search_type: str,
    query: str,
    limit: int = 100,
) -> dict[str, Any]:
    """Find Packet toolbar supporting display_filter, string, hex, and frame_number."""
    q = query.strip()
    if not q:
        return {"frames": [], "count": 0}
    if search_type == "frame":
        if not q.isdigit():
            return {"error": "Frame number must be numeric.", "frames": [], "count": 0}
        return {"frames": [int(q)], "count": 1}
    if search_type == "hex":
        clean_hex = re.sub(r"[^0-9a-fA-F]", "", q)
        if not clean_hex or len(clean_hex) % 2 != 0:
            return {"error": "Enter valid hex bytes (e.g. 47455420).", "frames": [], "count": 0}
        pairs = ":".join(clean_hex[i : i + 2] for i in range(0, len(clean_hex), 2))
        flt = f"frame contains {pairs}"
    elif search_type == "string":
        escaped = q.replace("\\", "\\\\").replace('"', '\\"')
        flt = f'frame contains "{escaped}"'
    else:
        flt = q

    proc = _run_tshark(["-r", str(pcap_path), "-Y", flt, "-T", "fields", "-e", "frame.number"], timeout=20)
    if proc.returncode != 0:
        return {"error": (proc.stderr or "Invalid search filter").strip(), "frames": [], "count": 0}
    frames = [int(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip().isdigit()]
    return {"filter_used": flt, "frames": frames[:limit], "count": len(frames)}


def export_packets_format(pcap_path: Path, fmt: str, display_filter: str = "") -> tuple[Path, str, str]:
    """Export all or filtered packets to pdml, psml, json, csv, ps, or text."""
    f = fmt.lower().strip()
    fmt_map = {
        "pdml": ("pdml", "application/xml", ".xml"),
        "psml": ("psml", "application/xml", ".psml.xml"),
        "json": ("json", "application/json", ".json"),
        "text": ("text", "text/plain", ".txt"),
        "ps": ("ps", "application/postscript", ".ps"),
        "csv": ("csv", "text/csv", ".csv"),
    }
    if f not in fmt_map:
        raise ValueError(f"Format must be one of: {', '.join(fmt_map.keys())}")
    tshark_fmt, mime, ext = fmt_map[f]
    out_name = f"packets_{uuid.uuid4().hex[:6]}{ext}"
    out_path = (settings.export_path / out_name).resolve()

    args = ["-r", str(pcap_path)]
    if display_filter.strip():
        args.extend(["-Y", display_filter.strip()])
    if f == "csv":
        args.extend([
            "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
            "-e", "frame.number", "-e", "frame.time_utc", "-e", "ip.src", "-e", "ip.dst",
            "-e", "_ws.col.Protocol", "-e", "frame.len", "-e", "_ws.col.Info",
        ])
    else:
        args.extend(["-T", tshark_fmt])
    proc = _run_tshark(args, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "Export failed").strip())
    out_path.write_text(proc.stdout, encoding="utf-8")
    return out_path, out_name, mime


def export_objects_summary(pcap_path: Path, protocol: str = "http") -> dict[str, Any]:
    """Extract embedded files/objects via `tshark --export-objects`."""
    p = protocol.lower().strip()
    if p not in {"http", "smb", "tftp", "imf", "dicom"}:
        raise ValueError("Object export protocol must be one of: http, smb, tftp, imf, dicom.")
    dest = Path(tempfile.mkdtemp(prefix=f"ns_obj_{p}_"))
    try:
        proc = _run_tshark(["-r", str(pcap_path), "-q", "--export-objects", f"{p},{dest}"], timeout=20)
        files = [
            {"name": f.name, "size_bytes": f.stat().st_size}
            for f in sorted(dest.iterdir())
            if f.is_file()
        ]
        return {"protocol": p, "count": len(files), "objects": files, "stderr": (proc.stderr or "").strip()}
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def run_lua_script(script_path: Path, pcap_path: Path) -> dict[str, Any]:
    """Execute a custom Lua dissector/tap script safely against a PCAP using TShark."""
    proc = _run_tshark(["-X", f"lua_script:{script_path}", "-r", str(pcap_path), "-c", "25"], timeout=15)
    return {
        "returncode": proc.returncode,
        "stdout": (proc.stdout or "")[:8000],
        "stderr": (proc.stderr or "")[:4000],
    }


def checksum_status_summary(pcap_path: Path) -> dict[str, int]:
    """Count IP/TCP/UDP checksum validation statuses (`Bad` vs `Good` vs `Unverified`)."""
    proc = _run_tshark([
        "-r", str(pcap_path),
        "-T", "fields",
        "-e", "ip.checksum.status", "-e", "tcp.checksum.status", "-e", "udp.checksum.status",
    ], timeout=15)
    counts = {"good": 0, "bad": 0, "unverified": 0}
    for ln in proc.stdout.splitlines():
        for val in ln.split("\t"):
            v = val.strip()
            if v == "1":
                counts["good"] += 1
            elif v == "0":
                counts["bad"] += 1
            elif v == "2":
                counts["unverified"] += 1
    return counts


def redact_sensitive_headers(text: str, enabled: bool = True) -> str:
    """Redact Authorization, Cookie, Set-Cookie, Bearer tokens, and secret query/form values."""
    if not enabled or not text:
        return text
    out = re.sub(r"(?i)((?:Authorization|Proxy-Authorization)\s*:\s*)[^\r\n]+", r"\1[MASKED]", text)
    out = re.sub(r"(?i)((?:Cookie|Set-Cookie)\s*:\s*)[^\r\n]+", r"\1[MASKED]", out)
    out = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", r"\1[MASKED]", out)
    out = re.sub(r"(?i)((?:api[_-]?key|token|sessionid|password|secret)\s*=\s*)[^&\s\r\n\"']+", r"\1[MASKED]", out)
    return out


def build_decryption_options(keys: list[Any]) -> list[str]:
    """Translate enabled SQLite decryption_keys into TShark `-o` options."""
    opts: list[str] = []
    for k in keys:
        if not getattr(k, "enabled", False):
            continue
        proto = (k.protocol or "").lower()
        ktype = (k.key_type or "").lower()
        val = (k.key_value or "").strip()
        if not val:
            continue
        if proto == "tls" and ktype == "keylog_file":
            opts.extend(["-o", f"tls.keylog_file:{val}"])
        elif proto == "wlan" and ktype in ("wpa-pwd", "wpa-psk", "wep"):
            opts.extend(["-o", f"uat:80211_keys:\"{ktype}\",\"{val}\""])
        elif proto == "kerberos" and ktype == "keytab":
            opts.extend(["-o", f"kerberos.file:{val}"])
    return opts
