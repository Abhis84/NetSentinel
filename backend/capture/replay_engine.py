"""Async PCAP Replay engine streaming packets, telemetry ticks, and alerts over WebSocket."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.capture.pcap_analyzer import read_pcap_packets
from backend.config import settings
from backend.database import session_scope
from backend.engine.feature_extractor import bucket_packets_by_window
from backend.engine.pipeline import DetectionPipeline
from backend.models import CaptureSession
from backend.ws_manager import ws_manager


def _serialize_alert(a) -> dict[str, Any]:
    return {
        "id": a.id,
        "session_id": a.session_id,
        "flow_id": a.flow_id,
        "timestamp": a.timestamp.isoformat(),
        "alert_type": a.alert_type,
        "severity": a.severity,
        "src_ip": a.src_ip,
        "dst_ip": a.dst_ip,
        "dst_port": a.dst_port,
        "detection_source": a.detection_source,
        "rf_prediction": a.rf_prediction,
        "rf_confidence": a.rf_confidence,
        "if_anomaly_score": a.if_anomaly_score,
        "composite_score": a.composite_score,
        "title": a.title,
        "explanation": a.explanation,
        "status": a.status,
    }


def _serialize_packet(p) -> dict[str, Any]:
    return {
        "id": p.id,
        "session_id": p.session_id,
        "timestamp": p.timestamp.isoformat(),
        "src_ip": p.src_ip,
        "dst_ip": p.dst_ip,
        "src_port": p.src_port,
        "dst_port": p.dst_port,
        "protocol": p.protocol,
        "length": p.length,
        "tcp_flags": p.tcp_flags,
        "info": p.info,
        "dns_query": p.dns_query,
        "dns_qtype": p.dns_qtype,
        "dns_rcode": p.dns_rcode,
        "is_flagged": p.is_flagged,
    }


class ReplayEngine:
    """Manages a single active PCAP replay task streaming over WS /ws/live."""

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._stop_event = asyncio.Event()
        self.active_session_id: int | None = None
        self.active_file: str | None = None
        self.progress: float = 0.0
        self.status: str = "idle"

    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def state(self) -> dict[str, Any]:
        return {
            "running": self.is_running(),
            "status": self.status,
            "session_id": self.active_session_id,
            "file_name": self.active_file,
            "progress": round(self.progress, 1),
        }

    async def start(
        self,
        file_path: Path,
        speed: float = 5.0,
        session_name: str | None = None,
    ) -> dict[str, Any]:
        if self.is_running():
            await self.stop()

        self._stop_event = asyncio.Event()
        name = session_name or f"Replay: {file_path.name} ({speed:g}x)"
        with session_scope() as db:
            cap_session = CaptureSession(
                name=name[:200],
                source_type="replay",
                interface_or_file=file_path.name,
                pcap_path=str(file_path.resolve()),
                status="running",
                speed_multiplier=float(speed),
                started_at=datetime.now(timezone.utc),
            )
            db.add(cap_session)
            db.flush()
            session_id = cap_session.id

        self.active_session_id = session_id
        self.active_file = file_path.name
        self.progress = 0.0
        self.status = "running"

        await ws_manager.broadcast(
            "session_status",
            {
                "session_id": session_id,
                "source_type": "replay",
                "status": "running",
                "file_name": file_path.name,
                "progress": 0.0,
                "speed": speed,
            },
        )

        self._task = asyncio.create_task(self._run_replay(session_id, file_path, float(speed)))
        return {"session_id": session_id, "name": name, "file_name": file_path.name, "speed": speed, "status": "running"}

    async def stop(self) -> dict[str, Any]:
        if self.is_running():
            self._stop_event.set()
            try:
                await asyncio.wait_for(self._task, timeout=5.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                if self._task:
                    self._task.cancel()
        sid = self.active_session_id
        self.status = "stopped"
        if sid is not None:
            with session_scope() as db:
                s = db.get(CaptureSession, sid)
                if s and s.status == "running":
                    s.status = "stopped"
                    s.ended_at = datetime.now(timezone.utc)
            await ws_manager.broadcast(
                "session_status",
                {"session_id": sid, "source_type": "replay", "status": "stopped", "progress": round(self.progress, 1)},
            )
        return self.state()

    async def _run_replay(self, session_id: int, file_path: Path, speed: float) -> None:
        try:
            packets = await asyncio.to_thread(read_pcap_packets, file_path)
            if not packets:
                with session_scope() as db:
                    s = db.get(CaptureSession, session_id)
                    if s:
                        s.status = "completed"
                        s.ended_at = datetime.now(timezone.utc)
                self.status = "completed"
                self.progress = 100.0
                await ws_manager.broadcast(
                    "session_status",
                    {"session_id": session_id, "source_type": "replay", "status": "completed", "progress": 100.0},
                )
                return

            win_sec = settings.flow_window_seconds
            buckets = bucket_packets_by_window(packets, window_seconds=win_sec)
            total_buckets = len(buckets)
            pipeline = DetectionPipeline()

            # Delay between windows scales inversely with replay speed (capped nicely for snappy UX)
            base_delay = min(win_sec / max(speed, 0.5), 2.5)
            delay_sec = max(0.25, base_delay)

            for idx, (w_start, w_end, indexed_pkts) in enumerate(buckets):
                if self._stop_event.is_set():
                    break
                win_pkts = [p for _, p in indexed_pkts]

                def _process_one():
                    with session_scope() as db:
                        s = db.get(CaptureSession, session_id)
                        if not s:
                            return None
                        res = pipeline.process_window_packets(
                            db, s, win_pkts, window_start=w_start, window_end=w_end, window_seconds=float(win_sec)
                        )
                        pkt_payload = [_serialize_packet(pm) for pm in res["packets"][-settings.ws_packet_sample_limit:]]
                        alert_payload = [_serialize_alert(am) for am in res["alerts"]]
                        metrics = {
                            "session_id": session_id,
                            "window_start": w_start.isoformat(),
                            "window_end": w_end.isoformat(),
                            "window_packets": len(res["packets"]),
                            "window_bytes": sum(p.length for p in win_pkts),
                            "window_alerts": len(alert_payload),
                            "total_packets": s.packet_count,
                            "total_bytes": s.byte_count,
                            "total_flows": s.flow_count,
                            "total_alerts": s.alert_count,
                            "progress": round(((idx + 1) / total_buckets) * 100.0, 1),
                        }
                        return pkt_payload, alert_payload, metrics

                result = await asyncio.to_thread(_process_one)
                if result is None:
                    break
                pkt_payload, alert_payload, metrics = result
                self.progress = metrics["progress"]

                if pkt_payload:
                    await ws_manager.broadcast("packet_batch", {"session_id": session_id, "packets": pkt_payload})
                for al in alert_payload:
                    await ws_manager.broadcast("alert", al)
                await ws_manager.broadcast("metrics_tick", metrics)

                if idx < total_buckets - 1:
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=delay_sec)
                    except asyncio.TimeoutError:
                        pass

            final_status = "stopped" if self._stop_event.is_set() else "completed"
            with session_scope() as db:
                s = db.get(CaptureSession, session_id)
                if s:
                    s.status = final_status
                    s.ended_at = datetime.now(timezone.utc)
            self.status = final_status
            if final_status == "completed":
                self.progress = 100.0
            await ws_manager.broadcast(
                "session_status",
                {
                    "session_id": session_id,
                    "source_type": "replay",
                    "status": final_status,
                    "progress": round(self.progress, 1),
                },
            )
        except Exception as exc:
            self.status = "error"
            with session_scope() as db:
                s = db.get(CaptureSession, session_id)
                if s:
                    s.status = "error"
                    s.error_message = str(exc)[:500]
                    s.ended_at = datetime.now(timezone.utc)
            await ws_manager.broadcast(
                "session_status",
                {
                    "session_id": session_id,
                    "source_type": "replay",
                    "status": "error",
                    "error": str(exc)[:300],
                },
            )


replay_engine = ReplayEngine()
