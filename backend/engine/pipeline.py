"""Unified detection pipeline fusing rules + Random Forest + Isolation Forest.

Phase 1 storage architecture:
- High-volume packet headers & flow summaries -> Embedded DuckDB (columnar, fast queries).
- Low-volume relational state (sessions, alerts, suspicious IPs, model runs, bookmarks) -> SQLite.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from backend.capture.packet_parser import NormalizedPacket
from backend.config import settings
from backend.duckdb_store import duckdb_store
from backend.engine.feature_extractor import (
    bucket_packets_by_window,
    extract_flows_from_window,
)
from backend.engine.ip_profiler import record_ip_alert, update_ip_stats
from backend.engine.ml_detector import MLDetector, MLPrediction, ml_detector
from backend.engine.ndr_detectors import get_mitre_mapping
from backend.engine.rule_detectors import RuleDetectorEngine, RuleHit
from backend.models import Alert, CaptureSession, Flow, Packet

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


@dataclass(slots=True)
class SerializedPacketStub:
    """Lightweight packet DTO returned for WebSocket streaming without creating SQLite ORM rows."""
    id: int
    session_id: int
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    length: int
    tcp_flags: str | None
    info: str
    dns_query: str | None
    dns_qtype: str | None
    dns_rcode: int | None
    is_flagged: bool = False
    process_name: str | None = None
    pid: int | None = None


def _score_to_severity(score: float) -> str:
    if score >= 0.85:
        return "Critical"
    if score >= 0.68:
        return "High"
    if score >= 0.48:
        return "Medium"
    return "Low"


def _build_explanation(
    rule_hits: list[RuleHit],
    ml_pred: MLPrediction,
    alert_type: str,
) -> tuple[str, dict[str, Any]]:
    parts: list[str] = []
    evidence: dict[str, Any] = {
        "rules": [],
        "ml": {
            "rf_label": ml_pred.rf_label,
            "rf_confidence": ml_pred.rf_confidence,
            "rf_probabilities": ml_pred.rf_probabilities,
            "if_anomaly_score": ml_pred.if_anomaly_score,
            "top_features": ml_pred.top_features,
        },
    }

    for hit in rule_hits:
        parts.extend(hit.reasons)
        evidence["rules"].append({"rule_id": hit.rule_id, "alert_type": hit.alert_type, "evidence": hit.evidence})

    if ml_pred.rf_label != "Normal" and ml_pred.rf_confidence >= settings.rf_confidence_threshold:
        parts.append(
            f"Random Forest classified flow as {ml_pred.rf_label} ({ml_pred.rf_confidence * 100:.1f}% confidence)"
        )
    if ml_pred.if_anomaly_score >= settings.if_anomaly_threshold:
        parts.append(
            f"Isolation Forest anomaly score {ml_pred.if_anomaly_score:.2f} "
            f"(threshold: {settings.if_anomaly_threshold:.2f})"
        )
    if not parts:
        parts.append(f"Flagged by hybrid telemetry heuristics as {alert_type}")

    if ml_pred.top_features:
        top_names = ", ".join(f"{f['feature']}={f['value']}" for f in ml_pred.top_features[:3])
        parts.append(f"Key features: {top_names}")

    return "; ".join(parts) + ".", evidence


class DetectionPipeline:
    """Processes normalized packet batches through flow extraction, rules, ML, DuckDB & SQLite."""

    def __init__(self, detector: MLDetector | None = None) -> None:
        self.ml = detector or ml_detector
        self.rule_engine = RuleDetectorEngine()
        self._dedup_keys: set[tuple[int, str, str, int]] = set()
        self._frame_seq: dict[int, int] = {}

    def reset(self) -> None:
        self.rule_engine.reset_baseline()
        self._dedup_keys.clear()
        self._frame_seq.clear()

    def process_window_packets(
        self,
        db: Session,
        session: CaptureSession,
        packets: list[NormalizedPacket],
        window_start: datetime | None = None,
        window_end: datetime | None = None,
        window_seconds: float | None = None,
        pcap_file: str | None = None,
        process_map: dict[tuple[str, int], tuple[str, int | None]] | None = None,
    ) -> dict[str, Any]:
        """Index packet headers/flows in DuckDB and persist only alerts/state in SQLite."""
        if not packets:
            return {"packets": [], "flows": [], "alerts": []}

        self.ml.ensure_loaded(auto_train=True)
        win_sec = float(window_seconds or settings.flow_window_seconds)
        w_start = window_start or min(p.timestamp for p in packets)
        w_end = window_end or max(p.timestamp for p in packets)
        start_seq = self._frame_seq.get(session.id, session.packet_count)

        total_bytes = 0
        ip_pkt_counts: dict[str, tuple[int, int, datetime]] = {}
        packet_stubs: list[SerializedPacketStub] = []
        sqlite_packets: list[Packet] = []
        persist_sqlite = bool(settings.persist_raw_packets_in_sqlite)

        for i, pkt in enumerate(packets):
            frame_no = start_seq + i + 1
            total_bytes += pkt.length
            proc_name: str | None = None
            pid: int | None = None
            if process_map:
                hit = process_map.get((pkt.src_ip, pkt.src_port or 0)) or process_map.get((pkt.dst_ip, pkt.dst_port or 0))
                if hit:
                    proc_name, pid = hit

            stub = SerializedPacketStub(
                id=frame_no,
                session_id=session.id,
                timestamp=pkt.timestamp,
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                src_port=pkt.src_port,
                dst_port=pkt.dst_port,
                protocol=pkt.protocol,
                length=pkt.length,
                tcp_flags=pkt.tcp_flags,
                info=pkt.info,
                dns_query=pkt.dns_query,
                dns_qtype=pkt.dns_qtype,
                dns_rcode=pkt.dns_rcode,
                is_flagged=False,
                process_name=proc_name,
                pid=pid,
            )
            packet_stubs.append(stub)

            if persist_sqlite:
                pm = Packet(
                    session_id=session.id,
                    timestamp=pkt.timestamp,
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    protocol=pkt.protocol,
                    length=pkt.length,
                    tcp_flags=pkt.tcp_flags,
                    info=pkt.info,
                    dns_query=pkt.dns_query,
                    dns_qtype=pkt.dns_qtype,
                    dns_rcode=pkt.dns_rcode,
                    is_flagged=False,
                )
                db.add(pm)
                sqlite_packets.append(pm)

            prev_c, prev_b, _ = ip_pkt_counts.get(pkt.src_ip, (0, 0, pkt.timestamp))
            ip_pkt_counts[pkt.src_ip] = (prev_c + 1, prev_b + pkt.length, pkt.timestamp)

        self._frame_seq[session.id] = start_seq + len(packets)

        for ip_str, (cnt, bts, ts) in ip_pkt_counts.items():
            update_ip_stats(db, ip_str, packet_count=cnt, byte_count=bts, timestamp=ts)

        indexed = list(enumerate(packets))
        flows = extract_flows_from_window(indexed, w_start, w_end, window_seconds=win_sec)

        duck_flows: list[dict[str, Any]] = []
        alert_models: list[Alert] = []
        flagged_indices: set[int] = set()
        bucket_id = int(w_start.timestamp() // max(win_sec, 1.0))

        for flow in flows:
            rule_hits = self.rule_engine.evaluate(flow)
            ml_pred = self.ml.predict(flow.features)

            duck_flows.append({
                "session_id": session.id,
                "window_start": flow.window_start.timestamp(),
                "window_end": flow.window_end.timestamp(),
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "proto": flow.protocol,
                "packet_count": flow.packet_count,
                "byte_count": flow.byte_count,
                "duration_ms": flow.duration_ms,
                "rf_label": ml_pred.rf_label,
                "rf_confidence": ml_pred.rf_confidence,
                "if_anomaly_score": ml_pred.if_anomaly_score,
            })

            ml_positive = (
                ml_pred.rf_label != "Normal" and ml_pred.rf_confidence >= settings.rf_confidence_threshold
            )
            if_positive = ml_pred.if_anomaly_score >= settings.if_anomaly_threshold
            small_benign_flow = flow.packet_count <= 3 and not rule_hits and ml_pred.if_anomaly_score < 0.85

            if not rule_hits and (small_benign_flow or (not ml_positive and not if_positive)):
                continue

            if rule_hits and (ml_positive or if_positive):
                detection_source = "Hybrid"
            elif rule_hits:
                detection_source = "Rule"
            else:
                detection_source = "ML"

            primary_rule = max(rule_hits, key=lambda h: SEVERITY_RANK.get(h.severity, 1)) if rule_hits else None
            if primary_rule:
                alert_type = primary_rule.alert_type
                title = primary_rule.title
                base_score = primary_rule.confidence
            elif ml_positive:
                alert_type = ml_pred.rf_label
                title = f"AI Detected {ml_pred.rf_label} from {flow.src_ip}"
                base_score = ml_pred.rf_confidence
            else:
                alert_type = "AnomalousTraffic"
                title = f"Unsupervised Traffic Anomaly from {flow.src_ip}"
                base_score = ml_pred.if_anomaly_score

            composite = base_score
            if ml_positive and primary_rule:
                composite = min(0.99, 0.55 * primary_rule.confidence + 0.30 * ml_pred.rf_confidence + 0.15 * ml_pred.if_anomaly_score)
            elif if_positive and primary_rule:
                composite = min(0.99, 0.72 * primary_rule.confidence + 0.28 * ml_pred.if_anomaly_score)
            elif ml_positive and if_positive:
                composite = min(0.98, 0.60 * ml_pred.rf_confidence + 0.40 * ml_pred.if_anomaly_score)
            composite = round(float(composite), 3)

            if primary_rule:
                sev = primary_rule.severity
                if composite >= 0.88 and sev == "High":
                    sev = "Critical"
            else:
                sev = _score_to_severity(composite)

            dedup_key = (session.id, flow.src_ip, alert_type, bucket_id)
            if dedup_key in self._dedup_keys:
                continue
            self._dedup_keys.add(dedup_key)

            # Collapse repeated alerts for same (session, src_ip, alert_type) within 60s into count/first_seen/last_seen
            from datetime import timedelta
            cutoff_dt = flow.window_end - timedelta(seconds=60)
            existing_alert = (
                db.query(Alert)
                .filter(
                    Alert.session_id == session.id,
                    Alert.src_ip == flow.src_ip,
                    Alert.alert_type == alert_type,
                    Alert.last_seen >= cutoff_dt,
                )
                .order_by(Alert.id.desc())
                .first()
            )
            if existing_alert is not None:
                existing_alert.count = int(existing_alert.count or 1) + 1
                existing_alert.last_seen = flow.window_end
                existing_alert.composite_score = max(float(existing_alert.composite_score), composite)
                for idx in flow.packet_indices:
                    flagged_indices.add(idx)
                continue

            mitre = get_mitre_mapping(alert_type)

            # Persist only flagged/alerted flows in SQLite for FK linkage & triage detail drawer
            flow_model = Flow(
                session_id=session.id,
                window_start=flow.window_start,
                window_end=flow.window_end,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                src_port=flow.src_port,
                dst_port=flow.dst_port,
                protocol=flow.protocol,
                packet_count=flow.packet_count,
                byte_count=flow.byte_count,
                duration_ms=flow.duration_ms,
                features_json=json.dumps(flow.features),
                rf_label=ml_pred.rf_label,
                rf_confidence=ml_pred.rf_confidence,
                if_anomaly_score=ml_pred.if_anomaly_score,
                rule_hits_json=json.dumps([h.rule_id for h in rule_hits]),
            )
            db.add(flow_model)
            db.flush()

            explanation, evidence = _build_explanation(rule_hits, ml_pred, alert_type)
            alert_model = Alert(
                session_id=session.id,
                flow_id=flow_model.id,
                timestamp=flow.window_end,
                alert_type=alert_type,
                severity=sev,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                dst_port=flow.dst_port,
                detection_source=detection_source,
                rf_prediction=ml_pred.rf_label,
                rf_confidence=ml_pred.rf_confidence,
                if_anomaly_score=ml_pred.if_anomaly_score,
                composite_score=composite,
                title=title[:250],
                explanation=explanation,
                evidence_json=json.dumps(evidence),
                status="New",
                analyst_notes="",
                count=1,
                first_seen=flow.window_start,
                last_seen=flow.window_end,
                mitre_tactic=mitre["tactic"],
                mitre_technique_id=mitre["technique_id"],
            )
            db.add(alert_model)
            alert_models.append(alert_model)

            for idx in flow.packet_indices:
                flagged_indices.add(idx)

            if flow.src_ip.startswith("SPOOFED/") and flow.src_ips_in_flow:
                for s_ip in flow.src_ips_in_flow[:10]:
                    record_ip_alert(
                        db,
                        s_ip,
                        severity="Medium" if sev in ("High", "Critical") else "Low",
                        alert_type=alert_type,
                        targeted_ports=flow.targeted_ports,
                        composite_score=composite * 0.7,
                        timestamp=flow.window_end,
                    )
            else:
                record_ip_alert(
                    db,
                    flow.src_ip,
                    severity=sev,
                    alert_type=alert_type,
                    targeted_ports=flow.targeted_ports,
                    composite_score=composite,
                    timestamp=flow.window_end,
                )

        for idx in flagged_indices:
            if 0 <= idx < len(packet_stubs):
                packet_stubs[idx].is_flagged = True
            if persist_sqlite and 0 <= idx < len(sqlite_packets):
                sqlite_packets[idx].is_flagged = True

        # Bulk-write packet headers & flow summaries to embedded DuckDB (milliseconds for 100k+ rows)
        active_pcap = pcap_file or session.interface_or_file
        duck_rows = [
            {
                "session_id": s.session_id,
                "frame_no": s.id,
                "ts": s.timestamp.timestamp(),
                "src_ip": s.src_ip,
                "dst_ip": s.dst_ip,
                "src_port": s.src_port,
                "dst_port": s.dst_port,
                "proto": s.protocol,
                "tcp_flags": s.tcp_flags,
                "length": s.length,
                "info": s.info,
                "dns_query": s.dns_query,
                "dns_qtype": s.dns_qtype,
                "dns_rcode": s.dns_rcode,
                "pcap_file": active_pcap,
                "byte_offset": 0,
                "process_name": s.process_name,
                "pid": s.pid,
                "is_flagged": s.is_flagged,
            }
            for s in packet_stubs
        ]
        duckdb_store.insert_packet_headers(duck_rows)
        duckdb_store.insert_flow_summaries(duck_flows)

        session.packet_count += len(packet_stubs)
        session.byte_count += total_bytes
        session.flow_count += len(flows)
        session.alert_count += len(alert_models)
        db.flush()

        return {
            "packets": packet_stubs,
            "flows": duck_flows,
            "alerts": alert_models,
        }

    def process_packets_batch(
        self,
        db: Session,
        session: CaptureSession,
        packets: list[NormalizedPacket],
        window_seconds: int | None = None,
    ) -> dict[str, int]:
        win_sec = window_seconds or settings.flow_window_seconds
        buckets = bucket_packets_by_window(packets, window_seconds=win_sec)
        total_pkts = 0
        total_flows = 0
        total_alerts = 0
        for w_start, w_end, indexed_pkts in buckets:
            win_pkts = [p for _, p in indexed_pkts]
            res = self.process_window_packets(
                db, session, win_pkts, window_start=w_start, window_end=w_end, window_seconds=float(win_sec)
            )
            total_pkts += len(res["packets"])
            total_flows += len(res["flows"])
            total_alerts += len(res["alerts"])
        db.commit()
        return {"packets": total_pkts, "flows": total_flows, "alerts": total_alerts}
