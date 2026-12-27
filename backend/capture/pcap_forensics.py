"""Non-destructive detailed forensic & traffic-health analysis for .pcap / .pcapng / .pcapng.zst files."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.capture import wireshark_engine as ws_eng
from backend.capture import wireshark_suite as suite
from backend.engine.ip_profiler import classify_ip_scope
from backend.engine.remediation import build_remediation
from backend.engine.threat_intel import threat_intel
from backend.models import Alert, CaptureSession, DecryptionKey
from backend.storage_manager import decompress_zst_temp
from ml.feature_spec import UNUSUAL_DNS_QTYPES, extract_subdomain, shannon_entropy

# Magic-byte signatures for container validation
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


class FileIntegritySection(BaseModel):
    file_name: str
    format: str
    sha256: str
    size_bytes: int
    packet_count: int = 0
    duration_seconds: float = 0.0
    link_layer: str = "Unknown"
    snaplen: str | None = None
    interfaces: list[str] = Field(default_factory=list)
    capture_comments: list[str] = Field(default_factory=list)
    truncation_warning: bool = False
    dropped_packets: int = 0
    out_of_order_packets: int = 0
    duplicate_packets: int = 0
    capinfos_raw: str = ""


class ProtocolBreakdownSection(BaseModel):
    hierarchy: list[dict[str, Any]] = Field(default_factory=list)
    top_conversations: list[dict[str, Any]] = Field(default_factory=list)
    top_endpoints: list[dict[str, Any]] = Field(default_factory=list)


class TimingDiagnosticsSection(BaseModel):
    rate_buckets: list[dict[str, Any]] = Field(default_factory=list)
    iat_stats_ms: dict[str, float] = Field(default_factory=dict)
    tcp_retransmissions: int = 0
    tcp_duplicate_acks: int = 0
    tcp_zero_windows: int = 0
    tcp_resets: int = 0
    tcp_fins: int = 0
    tcp_syns: int = 0
    tcp_synacks: int = 0
    rst_fin_ratio: float = 0.0
    avg_rtt_ms: float | None = None


class ApplicationAuditSection(BaseModel):
    dns_total_queries: int = 0
    dns_nxdomain_count: int = 0
    dns_nxdomain_ratio: float = 0.0
    dns_unusual_qtypes: dict[str, int] = Field(default_factory=dict)
    dns_max_query_len: int = 0
    dns_high_entropy_count: int = 0
    dns_samples: list[dict[str, Any]] = Field(default_factory=list)
    tls_sni_hosts: list[dict[str, Any]] = Field(default_factory=list)
    extracted_objects: dict[str, Any] = Field(default_factory=dict)
    decryption_enabled: bool = False
    decryption_badge: str = "Encrypted (Metadata Only)"
    redact_sensitive_headers: bool = True


class ThreatFinding(BaseModel):
    alert_id: int
    alert_type: str
    severity: str
    src_ip: str
    dst_ip: str | None = None
    dst_port: int | None = None
    detection_source: str
    composite_score: float
    count: int = 1
    first_seen: str | None = None
    last_seen: str | None = None
    mitre_tactic: str = "Discovery"
    mitre_technique_id: str = "T1046"
    title: str
    explanation: str
    inspector_filter: str
    remediation: dict[str, Any] = Field(default_factory=dict)


class PcapAnalysisReport(BaseModel):
    session_id: int
    generated_at: str
    integrity: FileIntegritySection
    protocols: ProtocolBreakdownSection
    diagnostics: TimingDiagnosticsSection
    applications: ApplicationAuditSection
    findings: list[ThreatFinding] = Field(default_factory=list)
    summary_headline: str = ""


def detect_container_format(file_path: Path) -> str:
    """Validate magic bytes without mutating the file."""
    if not file_path.is_file():
        raise FileNotFoundError(f"Capture file not found: {file_path.name}")
    size = file_path.stat().st_size
    if size < 4:
        raise ValueError("File is too small / truncated to be a valid PCAP or PCAPNG capture.")
    with file_path.open("rb") as fh:
        magic = fh.read(4)
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    if magic == ZSTD_MAGIC:
        return "pcapng.zst"
    raise ValueError(f"Unrecognized capture magic bytes ({magic.hex()}); file may be corrupt or not a PCAP/PCAPNG.")


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _safe_run(cmd: list[str], timeout: int = 25) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def _active_session_keylog(db: Session, session_id: int) -> Path | None:
    row = db.scalar(
        select(DecryptionKey).where(
            DecryptionKey.enabled.is_(True),
            DecryptionKey.protocol == "tls",
            DecryptionKey.key_type == "keylog_file",
            (DecryptionKey.session_id == session_id) | (DecryptionKey.pin_to_profile.is_(True)),
        )
    )
    if not row:
        return None
    p = Path(row.key_value)
    return p if p.is_file() else None


def run_detailed_analysis(db: Session, session: CaptureSession) -> PcapAnalysisReport:
    """Execute full non-destructive 5-section forensic analysis on a session's capture file."""
    orig_path = ws_eng.resolve_session_pcap(session.pcap_path)
    container_fmt = detect_container_format(orig_path)
    sha256 = compute_sha256(orig_path)
    file_size = orig_path.stat().st_size

    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if container_fmt == "pcapng.zst":
            tmp_dir = tempfile.TemporaryDirectory(prefix="ns_analysis_")
            work_path = decompress_zst_temp(orig_path, Path(tmp_dir.name))
        else:
            work_path = orig_path

        # --- Section 1: File Integrity & Container Metadata ---
        capinfos_raw = ""
        packet_count = session.packet_count
        duration_sec = 0.0
        link_layer = "Unknown"
        snaplen = None
        interfaces: list[str] = []
        comments: list[str] = []
        dropped = 0

        capinfos_bin = shutil.which("capinfos")
        if capinfos_bin:
            ci = _safe_run([capinfos_bin, str(work_path)], timeout=15)
            capinfos_raw = (ci.stdout or "").strip()
            for ln in capinfos_raw.splitlines():
                if ":" not in ln:
                    continue
                k, v = ln.split(":", 1)
                kl, vv = k.strip().lower(), v.strip()
                if "number of packets" in kl:
                    m = re.search(r"[\d,]+", vv)
                    if m:
                        packet_count = int(m.group(0).replace(",", ""))
                elif "capture duration" in kl:
                    m = re.search(r"[\d.]+", vv)
                    if m:
                        duration_sec = float(m.group(0))
                elif "file encapsulation" in kl:
                    link_layer = vv
                elif "packet size limit" in kl:
                    snaplen = vv
                elif "interface" in kl and "id" in kl:
                    interfaces.append(vv)
                elif "capture comment" in kl or "capture oper-sys" in kl or "capture application" in kl or "capture hardware" in kl:
                    comments.append(f"{k.strip()}: {vv}")
                elif "dropped" in kl:
                    m = re.search(r"\d+", vv)
                    if m:
                        dropped = int(m.group(0))

        truncation_warning = bool(
            (snaplen and "inferred" in snaplen.lower())
            or ("appears to have been cut short" in (capinfos_raw.lower()))
        )

        # Out-of-order timestamps & duplicate frame check + IAT + rate buckets
        tshark_bin = shutil.which("tshark")
        out_of_order = 0
        dup_count = 0
        rate_buckets: list[dict[str, Any]] = []
        iat_stats: dict[str, float] = {}
        tcp_stats = {
            "retrans": 0, "dup_ack": 0, "zero_win": 0, "rst": 0, "fin": 0, "syn": 0, "synack": 0,
        }
        rtt_vals: list[float] = []
        dns_q_total = 0
        dns_nxd = 0
        dns_unusual: Counter[str] = Counter()
        dns_max_len = 0
        dns_high_ent = 0
        dns_samples: list[dict[str, Any]] = []

        if tshark_bin:
            fields_cmd = [
                tshark_bin, "-n", "-r", str(work_path),
                "-T", "fields", "-E", "separator=\t", "-E", "quote=n", "-E", "occurrence=f",
                "-e", "frame.time_epoch",
                "-e", "frame.len",
                "-e", "frame.cap_len",
                "-e", "tcp.flags.str",
                "-e", "tcp.analysis.retransmission",
                "-e", "tcp.analysis.duplicate_ack",
                "-e", "tcp.analysis.zero_window",
                "-e", "tcp.analysis.ack_rtt",
                "-e", "dns.qry.name",
                "-e", "dns.qry.type",
                "-e", "dns.flags.rcode",
                "-e", "ip.src",
                "-e", "eth.src",
            ]
            fp = _safe_run(fields_cmd, timeout=25)
            prev_ts: float | None = None
            seen_sigs: set[str] = set()
            ts_list: list[float] = []
            buckets: dict[int, dict[str, int]] = {}
            ip_mac_map: dict[str, str] = {}

            for ln in fp.stdout.splitlines():
                parts = ln.split("\t")
                if len(parts) < 13:
                    parts.extend([""] * (13 - len(parts)))
                ts_s, flen_s, caplen_s, flags_s, retr, dack, zwin, rtt_s, dq, dqt, drc, ip_s, eth_s = parts[:13]
                try:
                    ts = float(ts_s) if ts_s else 0.0
                except ValueError:
                    ts = 0.0
                flen = int(flen_s) if flen_s.isdigit() else 0
                caplen = int(caplen_s) if caplen_s.isdigit() else flen
                if caplen < flen:
                    truncation_warning = True

                if prev_ts is not None and ts < prev_ts:
                    out_of_order += 1
                prev_ts = ts
                ts_list.append(ts)

                sig = f"{ts_s}|{flen}|{flags_s}|{ip_s}|{dq}"
                if sig in seen_sigs:
                    dup_count += 1
                else:
                    seen_sigs.add(sig)

                if ip_s and eth_s and ip_s not in ip_mac_map:
                    ip_mac_map[ip_s] = eth_s

                b = int(ts // 5.0) * 5
                entry = buckets.setdefault(b, {"packets": 0, "bytes": 0})
                entry["packets"] += 1
                entry["bytes"] += flen

                if retr:
                    tcp_stats["retrans"] += 1
                if dack:
                    tcp_stats["dup_ack"] += 1
                if zwin:
                    tcp_stats["zero_win"] += 1
                if flags_s:
                    if "R" in flags_s:
                        tcp_stats["rst"] += 1
                    if "F" in flags_s:
                        tcp_stats["fin"] += 1
                    if "S" in flags_s and "A" in flags_s:
                        tcp_stats["synack"] += 1
                    elif "S" in flags_s:
                        tcp_stats["syn"] += 1
                if rtt_s:
                    try:
                        rtt_vals.append(float(rtt_s) * 1000.0)
                    except ValueError:
                        pass

                if dq:
                    dns_q_total += 1
                    dns_max_len = max(dns_max_len, len(dq))
                    ent = shannon_entropy(extract_subdomain(dq))
                    if ent >= 3.6:
                        dns_high_ent += 1
                    qtype_clean = (dqt or "A").strip().upper()
                    if qtype_clean in UNUSUAL_DNS_QTYPES:
                        dns_unusual[qtype_clean] += 1
                    is_nxd = drc == "3"
                    if is_nxd:
                        dns_nxd += 1
                    if len(dns_samples) < 25:
                        dns_samples.append({"query": dq, "qtype": qtype_clean, "rcode": int(drc) if drc.isdigit() else None, "entropy": ent})

            if len(ts_list) >= 2:
                arr = np.diff(np.sort(np.asarray(ts_list, dtype=np.float64))) * 1000.0
                iat_stats = {
                    "min": round(float(np.min(arr)), 3),
                    "mean": round(float(np.mean(arr)), 3),
                    "median": round(float(np.median(arr)), 3),
                    "max": round(float(np.max(arr)), 3),
                    "std": round(float(np.std(arr)), 3),
                }
            rate_buckets = [
                {
                    "time": datetime.fromtimestamp(float(b), tz=timezone.utc).strftime("%H:%M:%S"),
                    "pps": round(v["packets"] / 5.0, 2),
                    "bps": round(v["bytes"] / 5.0, 1),
                    "packets": v["packets"],
                }
                for b, v in sorted(buckets.items())
            ][:60]
        else:
            ip_mac_map = {}

        # --- Section 2: Protocol Hierarchy, Conversations & Enriched Endpoints ---
        hierarchy = ws_eng.get_protocol_hierarchy(work_path) if tshark_bin else []
        top_convs = ws_eng.get_conversations(work_path, "tcp")[:20] if tshark_bin else []
        raw_eps = ws_eng.get_endpoints(work_path, "ip")[:20] if tshark_bin else []
        enriched_eps = []
        for ep in raw_eps:
            ip_addr = ep["address"]
            mac = ip_mac_map.get(ip_addr)
            vendor = "Unknown"
            if mac:
                try:
                    vendor = threat_intel.lookup_mac_vendor(mac)
                except Exception:
                    vendor = "Unknown"
            enriched_eps.append({
                **ep,
                "ip_scope": classify_ip_scope(ip_addr),
                "mac": mac,
                "vendor": vendor,
            })

        # --- Section 4: TLS/QUIC Metadata, Extracted Objects & Optional Decryption Audit ---
        objs = ws_eng.extract_app_objects(work_path) if tshark_bin else {"tls_sni": []}
        eo_http = suite.export_objects_summary(work_path, "http") if tshark_bin else {"count": 0, "objects": []}
        keylog = _active_session_keylog(db, session.id)
        dec_enabled = keylog is not None

        # --- Section 5: Hybrid Threat Findings & Evidence Links ---
        alerts = list(
            db.scalars(select(Alert).where(Alert.session_id == session.id).order_by(desc(Alert.composite_score))).all()
        )
        findings: list[ThreatFinding] = []
        for a in alerts[:50]:
            if a.src_ip and "/" not in a.src_ip and a.src_ip != "MULTIPLE":
                flt = f"ip.addr == {a.src_ip}" + (f" && tcp.port == {a.dst_port}" if a.dst_port else "")
            elif a.dst_ip:
                flt = f"ip.addr == {a.dst_ip}"
            else:
                flt = "tcp.flags.syn == 1"
            findings.append(
                ThreatFinding(
                    alert_id=a.id,
                    alert_type=a.alert_type,
                    severity=a.severity,
                    src_ip=a.src_ip,
                    dst_ip=a.dst_ip,
                    dst_port=a.dst_port,
                    detection_source=a.detection_source,
                    composite_score=a.composite_score,
                    count=int(getattr(a, "count", 1) or 1),
                    first_seen=a.first_seen.isoformat() if getattr(a, "first_seen", None) else a.timestamp.isoformat(),
                    last_seen=a.last_seen.isoformat() if getattr(a, "last_seen", None) else a.timestamp.isoformat(),
                    mitre_tactic=getattr(a, "mitre_tactic", "Discovery") or "Discovery",
                    mitre_technique_id=getattr(a, "mitre_technique_id", "T1046") or "T1046",
                    title=a.title,
                    explanation=a.explanation,
                    inspector_filter=flt,
                    remediation=build_remediation(a.src_ip, a.alert_type),
                )
            )

        headline = (
            f"Inspected {packet_count:,} packets ({container_fmt}, {file_size:,} B) over {duration_sec:.2f}s — "
            f"{len(findings)} finding(s), {tcp_stats['retrans']} TCP retransmissions, "
            f"{'TLS key attached' if dec_enabled else 'Encrypted (Metadata Only)'}."
        )

        return PcapAnalysisReport(
            session_id=session.id,
            generated_at=datetime.now(timezone.utc).isoformat(),
            summary_headline=headline,
            integrity=FileIntegritySection(
                file_name=orig_path.name,
                format=container_fmt,
                sha256=sha256,
                size_bytes=file_size,
                packet_count=packet_count,
                duration_seconds=round(duration_sec, 4),
                link_layer=link_layer,
                snaplen=snaplen,
                interfaces=interfaces,
                capture_comments=comments,
                truncation_warning=truncation_warning,
                dropped_packets=dropped,
                out_of_order_packets=out_of_order,
                duplicate_packets=dup_count,
                capinfos_raw=capinfos_raw,
            ),
            protocols=ProtocolBreakdownSection(
                hierarchy=hierarchy,
                top_conversations=top_convs,
                top_endpoints=enriched_eps,
            ),
            diagnostics=TimingDiagnosticsSection(
                rate_buckets=rate_buckets,
                iat_stats_ms=iat_stats,
                tcp_retransmissions=tcp_stats["retrans"],
                tcp_duplicate_acks=tcp_stats["dup_ack"],
                tcp_zero_windows=tcp_stats["zero_win"],
                tcp_resets=tcp_stats["rst"],
                tcp_fins=tcp_stats["fin"],
                tcp_syns=tcp_stats["syn"],
                tcp_synacks=tcp_stats["synack"],
                rst_fin_ratio=round(tcp_stats["rst"] / max(tcp_stats["fin"], 1), 3),
                avg_rtt_ms=round(float(np.mean(rtt_vals)), 3) if rtt_vals else None,
            ),
            applications=ApplicationAuditSection(
                dns_total_queries=dns_q_total,
                dns_nxdomain_count=dns_nxd,
                dns_nxdomain_ratio=round(dns_nxd / max(dns_q_total, 1), 3) if dns_q_total else 0.0,
                dns_unusual_qtypes=dict(dns_unusual),
                dns_max_query_len=dns_max_len,
                dns_high_entropy_count=dns_high_ent,
                dns_samples=dns_samples,
                tls_sni_hosts=objs.get("tls_sni", []),
                extracted_objects={"http": eo_http},
                decryption_enabled=dec_enabled,
                decryption_badge="Decrypted (Key Attached)" if dec_enabled else "Encrypted (Metadata Only)",
                redact_sensitive_headers=True,
            ),
            findings=findings,
        )
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()
