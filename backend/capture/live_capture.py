"""Real-time multi-interface passive capture with dumpcap ring buffers, zstd compression, and DuckDB indexing."""

from __future__ import annotations

import re
import shutil
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.capture.packet_parser import (
    TSHARK_FIELDS,
    TSHARK_FIELD_SEPARATOR,
    NormalizedPacket,
    check_tshark_status,
    parse_scapy_packet,
    parse_tshark_fields_line,
)
from backend.config import settings
from backend.database import session_scope
from backend.engine.pipeline import DetectionPipeline
from backend.models import CaptureSession
from backend.storage_manager import compress_pcap_to_zst
from backend.ws_manager import ws_manager


def _probe_dumpcap_capabilities(dumpcap_bin: str) -> dict[str, bool]:
    """Detect optional flags dynamically so older/newer Wireshark builds never crash."""
    caps = {"compress_zstd": False, "process_info": False}
    try:
        proc = subprocess.run([dumpcap_bin, "--help"], capture_output=True, text=True, timeout=5, check=False)
        help_text = (proc.stdout or "") + (proc.stderr or "")
        caps["compress_zstd"] = "--compress" in help_text
        caps["process_info"] = "--process-info" in help_text
    except Exception:
        pass
    return caps


def _build_process_lookup() -> dict[tuple[str, int], tuple[str, int | None]]:
    """Build passive (ip, port) -> (process_name, pid) lookup map via ss -tunp."""
    mapping: dict[tuple[str, int], tuple[str, int | None]] = {}
    try:
        proc = subprocess.run(["ss", "-tunp"], capture_output=True, text=True, timeout=3, check=False)
        for line in proc.stdout.splitlines()[1:200]:
            parts = line.split()
            if len(parts) < 6:
                continue
            local_addr = parts[4]
            proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""
            m_proc = re.search(r'"([^"]+)",pid=(\d+)', proc_info)
            if not m_proc:
                continue
            pname = m_proc.group(1)
            pid = int(m_proc.group(2))
            if ":" in local_addr:
                ip_part, port_s = local_addr.rsplit(":", 1)
                ip_clean = ip_part.strip("[]")
                if port_s.isdigit():
                    mapping[(ip_clean, int(port_s))] = (pname, pid)
    except Exception:
        pass
    return mapping


def _build_tshark_cmd(
    tshark_path: str,
    interfaces: list[str],
    filters: dict[str, str],
) -> list[str]:
    cmd = [tshark_path, "-l", "-n", "-q"]
    for iface in interfaces:
        cmd.extend(["-i", iface])
        flt = (filters.get(iface) or "").strip()
        if flt:
            cmd.extend(["-f", flt])
    cmd.extend([
        "-T", "fields",
        "-E", f"separator={TSHARK_FIELD_SEPARATOR}",
        "-E", "quote=n",
        "-E", "occurrence=f",
    ])
    for field in TSHARK_FIELDS:
        cmd.extend(["-e", field])
    return cmd


def _build_dumpcap_cmd(
    dumpcap_bin: str,
    interfaces: list[str],
    filters: dict[str, str],
    out_prefix: Path,
    filesize_kb: int,
    max_files: int,
    compress: bool,
) -> tuple[list[str], bool]:
    caps = _probe_dumpcap_capabilities(dumpcap_bin)
    cmd = [dumpcap_bin, "-Q"]
    if len(interfaces) > 1:
        cmd.append("-t")  # separate capture thread per interface
    for iface in interfaces:
        cmd.extend(["-i", iface])
        flt = (filters.get(iface) or "").strip()
        if flt:
            cmd.extend(["-f", flt])
    if caps["process_info"]:
        cmd.append("--process-info=basic")
    cmd.extend([
        "-b", f"filesize:{max(100, int(filesize_kb))}",
        "-b", f"files:{max(2, int(max_files))}",
        "-b", "printname:stdout",
        "-w", str(out_prefix),
    ])
    native_compress = False
    if compress and caps["compress_zstd"]:
        cmd.extend(["--compress", "zstd"])
        native_compress = True
    return cmd, native_compress


class LiveCaptureManager:
    """Manages passive multi-interface real-time capture with rotating zstd-compressed ring buffers."""

    def __init__(self) -> None:
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._proc: subprocess.Popen[str] | None = None
        self._dumpcap_proc: subprocess.Popen[str] | None = None
        self.active_session_id: int | None = None
        self.active_interface: str | None = None
        self.active_interfaces: list[str] = []
        self.active_segments: list[str] = []
        self.current_pcap_file: Path | None = None
        self.capture_engine: str = "tshark"
        self.status: str = "idle"
        self.last_error: str | None = None
        self.live_packets: int = 0
        self.live_pps: float = 0.0
        self.live_bps: float = 0.0

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def get_interfaces(self) -> dict[str, Any]:
        return check_tshark_status(settings.default_tshark_path)

    def active_file_paths(self) -> set[Path]:
        if self.current_pcap_file and self.is_running():
            return {self.current_pcap_file.resolve()}
        return set()

    def state(self) -> dict[str, Any]:
        return {
            "running": self.is_running(),
            "status": self.status,
            "session_id": self.active_session_id,
            "interface": self.active_interface,
            "interfaces": self.active_interfaces,
            "capture_engine": self.capture_engine,
            "segments": self.active_segments[-10:],
            "live_packets": self.live_packets,
            "live_pps": round(self.live_pps, 1),
            "live_bps": round(self.live_bps, 1),
            "last_error": self.last_error,
        }

    def start(
        self,
        interface: str | None = None,
        interfaces: list[str] | None = None,
        filters: dict[str, str] | None = None,
        session_name: str | None = None,
        bpf_filter: str | None = None,
        compress: bool | None = None,
        ring_filesize_kb: int | None = None,
        ring_files: int | None = None,
    ) -> dict[str, Any]:
        if self.is_running():
            raise RuntimeError("A live capture session is already running. Stop it first.")

        chosen = list(interfaces or ([interface] if interface else []))
        chosen = [c.strip() for c in chosen if c and c.strip()]
        if not chosen:
            raise ValueError("Select at least one network interface.")

        tshark_info = check_tshark_status(settings.default_tshark_path)
        tshark_bin = tshark_info.get("path") or shutil.which(settings.default_tshark_path)
        if not tshark_info["live_capture_ready"]:
            raise PermissionError(tshark_info["message"])

        allowed = {i["name"] for i in tshark_info.get("all_interfaces", tshark_info.get("interfaces", []))}
        invalid = [i for i in chosen if allowed and i not in allowed]
        if invalid:
            raise ValueError(f"Interface(s) not available: {', '.join(invalid)}")

        filter_map = dict(filters or {})
        if bpf_filter and bpf_filter.strip() and len(chosen) == 1:
            filter_map.setdefault(chosen[0], bpf_filter.strip())

        use_compress = settings.compress_live_captures if compress is None else bool(compress)
        fs_kb = int(ring_filesize_kb or settings.ring_buffer_filesize_kb)
        max_f = int(ring_files or settings.ring_buffer_files)

        name = session_name or f"Live: {', '.join(chosen)}"
        with session_scope() as db:
            cap_session = CaptureSession(
                name=name[:200],
                source_type="live",
                interface_or_file=",".join(chosen),
                status="running",
                started_at=datetime.now(timezone.utc),
            )
            db.add(cap_session)
            db.flush()
            session_id = cap_session.id
            pcap_prefix = (settings.live_capture_path / f"live_session_{session_id}.pcapng").resolve()
            cap_session.pcap_path = str(pcap_prefix)

        self._stop_event.clear()
        self.active_session_id = session_id
        self.active_interface = chosen[0]
        self.active_interfaces = chosen
        self.active_segments = []
        self.current_pcap_file = pcap_prefix
        self.capture_engine = "tshark+dumpcap" if (tshark_bin and shutil.which("dumpcap")) else ("tshark" if tshark_bin else "scapy")
        self.status = "running"
        self.last_error = None
        self.live_packets = 0
        self.live_pps = 0.0
        self.live_bps = 0.0

        # Launch dumpcap with ring buffer + printname:stdout
        dumpcap_bin = shutil.which("dumpcap")
        native_zstd = False
        if dumpcap_bin:
            dcmd, native_zstd = _build_dumpcap_cmd(
                dumpcap_bin, chosen, filter_map, pcap_prefix, fs_kb, max_f, use_compress
            )
            try:
                self._dumpcap_proc = subprocess.Popen(
                    dcmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                )
                threading.Thread(
                    target=self._watch_dumpcap_segments,
                    args=(session_id, self._dumpcap_proc, use_compress and not native_zstd),
                    daemon=True,
                ).start()
            except Exception:
                self._dumpcap_proc = None

        ws_manager.broadcast_threadsafe(
            "session_status",
            {
                "session_id": session_id,
                "source_type": "live",
                "interface": chosen[0],
                "interfaces": chosen,
                "status": "running",
                "capture_engine": self.capture_engine,
                "compress_zstd": use_compress,
                "ring_filesize_kb": fs_kb,
                "ring_files": max_f,
            },
        )

        self._thread = threading.Thread(
            target=self._capture_loop,
            args=(session_id, chosen, filter_map, tshark_bin),
            daemon=True,
        )
        self._thread.start()
        return {
            "session_id": session_id,
            "interface": chosen[0],
            "interfaces": chosen,
            "name": name,
            "capture_engine": self.capture_engine,
            "compress_zstd": use_compress,
            "ring_filesize_kb": fs_kb,
            "ring_files": max_f,
            "status": "running",
        }

    def _watch_dumpcap_segments(self, session_id: int, proc: subprocess.Popen[str], post_compress: bool) -> None:
        """Read rotated filenames from `dumpcap -b printname:stdout` and compress completed segments to .zst."""
        prev_seg: Path | None = None
        if proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                seg_str = line.strip()
                if not seg_str:
                    continue
                new_seg = Path(seg_str).resolve()
                self.current_pcap_file = new_seg
                # Compress previous completed segment asynchronously while dumpcap writes the new one
                if prev_seg is not None and prev_seg.exists() and prev_seg != new_seg:
                    final_path = compress_pcap_to_zst(prev_seg, remove_source=True) if post_compress else prev_seg
                    self.active_segments.append(final_path.name)
                    self._update_session_pcap(session_id, final_path)
                prev_seg = new_seg
        except Exception:
            pass
        finally:
            if prev_seg is not None and prev_seg.exists():
                final_path = compress_pcap_to_zst(prev_seg, remove_source=True) if post_compress else prev_seg
                self.active_segments.append(final_path.name)
                self._update_session_pcap(session_id, final_path)

    @staticmethod
    def _update_session_pcap(session_id: int, path: Path) -> None:
        try:
            with session_scope() as db:
                s = db.get(CaptureSession, session_id)
                if s:
                    s.pcap_path = str(path.resolve())
        except Exception:
            pass

    def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        for p in (self._proc, self._dumpcap_proc):
            if p is not None and p.poll() is None:
                try:
                    p.terminate()
                    p.wait(timeout=3.0)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=4.0)
        self._proc = None
        self._dumpcap_proc = None

        sid = self.active_session_id
        self.status = "stopped"
        self.live_pps = 0.0
        self.live_bps = 0.0
        if sid is not None:
            # Ensure final segment is compressed if watcher finished early
            if self.current_pcap_file and self.current_pcap_file.exists() and settings.compress_live_captures:
                final_path = compress_pcap_to_zst(self.current_pcap_file, remove_source=True)
                self.current_pcap_file = final_path
                self._update_session_pcap(sid, final_path)
            with session_scope() as db:
                s = db.get(CaptureSession, sid)
                if s and s.status == "running":
                    s.status = "stopped"
                    s.ended_at = datetime.now(timezone.utc)
            ws_manager.broadcast_threadsafe(
                "session_status",
                {"session_id": sid, "source_type": "live", "status": "stopped"},
            )
        return self.state()

    def _capture_loop(
        self,
        session_id: int,
        interfaces: list[str],
        filters: dict[str, str],
        tshark_bin: str | None,
    ) -> None:
        pipeline = DetectionPipeline()
        detect_interval = max(1.0, float(settings.live_detect_interval_seconds))
        ws_flush_interval = max(0.2, float(settings.live_ws_flush_seconds))
        win_sec = float(settings.flow_window_seconds)

        incoming: deque[NormalizedPacket] = deque(maxlen=25000)
        inc_lock = threading.Lock()
        reader_error: list[str] = []

        def _flush_batch(batch: list[NormalizedPacket], elapsed: float) -> None:
            if not batch:
                return
            proc_map = _build_process_lookup()
            active_file_name = self.current_pcap_file.name if self.current_pcap_file else f"live_session_{session_id}.pcapng"
            with session_scope() as db:
                s = db.get(CaptureSession, session_id)
                if not s:
                    return
                res = pipeline.process_window_packets(
                    db,
                    s,
                    batch,
                    window_seconds=max(win_sec, elapsed),
                    pcap_file=active_file_name,
                    process_map=proc_map,
                )
                self.live_packets = s.packet_count
                self.live_pps = len(batch) / max(elapsed, 0.25)
                self.live_bps = sum(p.length for p in batch) / max(elapsed, 0.25)

                pkt_payload = [
                    {
                        "id": pm.id,
                        "session_id": pm.session_id,
                        "timestamp": pm.timestamp.isoformat(),
                        "src_ip": pm.src_ip,
                        "dst_ip": pm.dst_ip,
                        "src_port": pm.src_port,
                        "dst_port": pm.dst_port,
                        "protocol": pm.protocol,
                        "length": pm.length,
                        "tcp_flags": pm.tcp_flags,
                        "info": pm.info,
                        "dns_query": pm.dns_query,
                        "dns_qtype": pm.dns_qtype,
                        "dns_rcode": pm.dns_rcode,
                        "is_flagged": pm.is_flagged,
                        "process_name": pm.process_name,
                        "pid": pm.pid,
                    }
                    for pm in res["packets"][-settings.ws_packet_sample_limit :]
                ]
                if pkt_payload:
                    ws_manager.broadcast_threadsafe(
                        "packet_batch",
                        {"session_id": session_id, "packets": pkt_payload},
                    )
                for al in res["alerts"]:
                    ws_manager.broadcast_threadsafe(
                        "alert",
                        {
                            "id": al.id,
                            "session_id": al.session_id,
                            "timestamp": al.timestamp.isoformat(),
                            "alert_type": al.alert_type,
                            "severity": al.severity,
                            "src_ip": al.src_ip,
                            "dst_ip": al.dst_ip,
                            "detection_source": al.detection_source,
                            "rf_prediction": al.rf_prediction,
                            "rf_confidence": al.rf_confidence,
                            "if_anomaly_score": al.if_anomaly_score,
                            "composite_score": al.composite_score,
                            "title": al.title,
                            "explanation": al.explanation,
                            "status": al.status,
                        },
                    )
                ws_manager.broadcast_threadsafe(
                    "metrics_tick",
                    {
                        "session_id": session_id,
                        "window_packets": len(batch),
                        "window_bytes": sum(p.length for p in batch),
                        "window_alerts": len(res["alerts"]),
                        "total_packets": s.packet_count,
                        "total_bytes": s.byte_count,
                        "total_flows": s.flow_count,
                        "total_alerts": s.alert_count,
                        "live_pps": round(self.live_pps, 1),
                        "live_bps": round(self.live_bps, 1),
                    },
                )

        def _tshark_reader(proc: subprocess.Popen[str]) -> None:
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    if self._stop_event.is_set():
                        break
                    norm = parse_tshark_fields_line(line)
                    if norm is not None:
                        with inc_lock:
                            incoming.append(norm)
            except Exception as exc:
                reader_error.append(str(exc))

        def _run_tshark(bin_path: str) -> None:
            cmd = _build_tshark_cmd(bin_path, interfaces, filters)
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
            self._proc = proc
            threading.Thread(target=_tshark_reader, args=(proc,), daemon=True).start()

            last_flush = time.monotonic()
            last_heartbeat = time.monotonic()
            try:
                while not self._stop_event.is_set():
                    time.sleep(ws_flush_interval)
                    if proc.poll() is not None and not self._stop_event.is_set():
                        err = (proc.stderr.read() if proc.stderr else "") or "tshark exited unexpectedly"
                        raise RuntimeError(err.strip()[:400])
                    now = time.monotonic()
                    with inc_lock:
                        batch_len = len(incoming)
                    if batch_len > 0 and (now - last_flush >= detect_interval or batch_len >= 40 or (now - last_flush >= 0.8)):
                        with inc_lock:
                            batch = list(incoming)
                            incoming.clear()
                        elapsed = max(now - last_flush, 0.25)
                        last_flush = now
                        _flush_batch(batch, elapsed)
                    elif now - last_heartbeat >= 2.0:
                        self.live_pps = 0.0
                        self.live_bps = 0.0
                        last_heartbeat = now
                        ws_manager.broadcast_threadsafe(
                            "metrics_tick",
                            {
                                "session_id": session_id,
                                "window_packets": 0,
                                "window_bytes": 0,
                                "window_alerts": 0,
                                "total_packets": self.live_packets,
                                "live_pps": 0.0,
                                "live_bps": 0.0,
                            },
                        )

                with inc_lock:
                    remainder = list(incoming)
                    incoming.clear()
                if remainder:
                    _flush_batch(remainder, max(time.monotonic() - last_flush, 0.5))
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except Exception:
                        proc.kill()
                self._proc = None

        def _run_scapy() -> None:
            from scapy.sendrecv import AsyncSniffer

            def _on_pkt(pkt) -> None:
                norm = parse_scapy_packet(pkt)
                if norm is not None:
                    with inc_lock:
                        incoming.append(norm)

            sniffer = AsyncSniffer(
                iface=interfaces[0] if len(interfaces) == 1 else interfaces,
                filter=filters.get(interfaces[0]) or None,
                prn=_on_pkt,
                store=False,
            )
            sniffer.start()
            last_flush = time.monotonic()
            try:
                while not self._stop_event.is_set():
                    time.sleep(detect_interval)
                    with inc_lock:
                        batch = list(incoming)
                        incoming.clear()
                    elapsed = max(time.monotonic() - last_flush, 0.5)
                    last_flush = time.monotonic()
                    _flush_batch(batch, elapsed)
            finally:
                sniffer.stop()
                with inc_lock:
                    remainder = list(incoming)
                    incoming.clear()
                if remainder:
                    _flush_batch(remainder, max(time.monotonic() - last_flush, 0.5))

        try:
            if tshark_bin:
                _run_tshark(tshark_bin)
            else:
                _run_scapy()
            if reader_error and not self._stop_event.is_set():
                raise RuntimeError(reader_error[0])
        except Exception as exc:
            self.last_error = str(exc)
            self.status = "error"
            self.live_pps = 0.0
            self.live_bps = 0.0
            with session_scope() as db:
                s = db.get(CaptureSession, session_id)
                if s:
                    s.status = "error"
                    s.error_message = str(exc)[:500]
                    s.ended_at = datetime.now(timezone.utc)
            ws_manager.broadcast_threadsafe(
                "session_status",
                {
                    "session_id": session_id,
                    "source_type": "live",
                    "status": "error",
                    "error": str(exc)[:300],
                },
            )


live_capture_manager = LiveCaptureManager()
