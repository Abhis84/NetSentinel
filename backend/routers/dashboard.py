"""Dashboard summary, protocol distribution, packets, and flows endpoints (DuckDB-backed)."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from backend.capture.live_capture import live_capture_manager
from backend.capture.replay_engine import replay_engine
from backend.database import get_db
from backend.duckdb_store import duckdb_store
from backend.engine.ml_detector import ml_detector
from backend.models import Alert, CaptureSession, SuspiciousIP

router = APIRouter(prefix="/api", tags=["dashboard"])

ALL_PROTOCOLS = ["TCP", "UDP", "ICMP", "DNS", "HTTP", "TLS", "ARP", "Other"]


@router.get("/dashboard/summary")
def dashboard_summary(
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    duck_stats = duckdb_store.stats_summary(session_id=session_id)

    alert_stmt = select(Alert)
    if session_id:
        alert_stmt = alert_stmt.where(Alert.session_id == session_id)
    alerts = list(db.scalars(alert_stmt.order_by(desc(Alert.timestamp))).all())

    sev_counts = Counter(a.severity for a in alerts)
    status_counts = Counter(a.status for a in alerts)
    type_counts = Counter(a.alert_type for a in alerts)
    open_alerts = status_counts.get("New", 0) + status_counts.get("Investigating", 0)

    # Merge alert counts into DuckDB 5s timeline buckets
    timeline_by_ts = {item["ts"]: {"time": item["time"], "packets": item["packets"], "bytes": item["bytes"], "alerts": 0} for item in duck_stats["timeline"]}
    for a in alerts:
        bucket_ts = int(a.timestamp.timestamp() // 5) * 5
        if bucket_ts in timeline_by_ts:
            timeline_by_ts[bucket_ts]["alerts"] += 1
    timeline = [timeline_by_ts[k] for k in sorted(timeline_by_ts.keys())][-40:]

    top_ips = list(db.scalars(select(SuspiciousIP).order_by(desc(SuspiciousIP.risk_score)).limit(6)).all())
    high_risk_count = db.scalar(select(func.count(SuspiciousIP.ip)).where(SuspiciousIP.risk_score >= 40.0)) or 0
    avg_risk = db.scalar(select(func.coalesce(func.avg(SuspiciousIP.risk_score), 0.0)).where(SuspiciousIP.alert_count > 0)) or 0.0

    total_flows = duck_stats["total_flows"]
    anomaly_rate = round((duck_stats["anomalous_flows"] / total_flows) * 100.0, 1) if total_flows else 0.0

    ml_metrics = ml_detector.metrics or {}
    sessions_count = db.scalar(select(func.count(CaptureSession.id))) or 0

    return {
        "kpis": {
            "total_packets": duck_stats["total_packets"],
            "total_bytes": duck_stats["total_bytes"],
            "total_flows": total_flows,
            "total_alerts": len(alerts),
            "open_alerts": int(open_alerts),
            "suspicious_ips": int(high_risk_count),
            "avg_risk_score": round(float(avg_risk), 1),
            "anomaly_rate_pct": anomaly_rate,
            "sessions_count": int(sessions_count),
        },
        "severity_breakdown": {
            "Critical": sev_counts.get("Critical", 0),
            "High": sev_counts.get("High", 0),
            "Medium": sev_counts.get("Medium", 0),
            "Low": sev_counts.get("Low", 0),
        },
        "alert_types": dict(type_counts),
        "timeline": timeline,
        "recent_alerts": [
            {
                "id": a.id,
                "session_id": a.session_id,
                "timestamp": a.timestamp.isoformat(),
                "alert_type": a.alert_type,
                "severity": a.severity,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "detection_source": a.detection_source,
                "composite_score": a.composite_score,
                "title": a.title,
                "status": a.status,
            }
            for a in alerts[:8]
        ],
        "top_ips": [
            {
                "ip": ip.ip,
                "ip_scope": ip.ip_scope,
                "risk_score": ip.risk_score,
                "alert_count": ip.alert_count,
                "total_packets": ip.total_packets,
                "tag": ip.tag,
            }
            for ip in top_ips
        ],
        "ml_badge": {
            "dataset_source": ml_metrics.get("dataset_source", "synthetic_bootstrap"),
            "is_synthetic": bool(ml_metrics.get("is_synthetic", True)),
            "rf_f1_macro": ml_metrics.get("rf_f1_macro", 0.0),
        },
        "live_state": live_capture_manager.state(),
        "replay_state": replay_engine.state(),
    }


@router.get("/protocols")
def protocol_distribution(session_id: int | None = Query(default=None)):
    data = duckdb_store.protocol_breakdown(session_id=session_id)
    counts_map = data["counts"]
    total_pkts = sum(v["packets"] for v in counts_map.values())
    total_bytes = sum(v["bytes"] for v in counts_map.values())

    breakdown = []
    seen = set()
    for proto in ALL_PROTOCOLS:
        stats = counts_map.get(proto, {"packets": 0, "bytes": 0})
        seen.add(proto)
        breakdown.append({
            "protocol": proto,
            "packets": stats["packets"],
            "bytes": stats["bytes"],
            "packet_pct": round((stats["packets"] / total_pkts) * 100.0, 1) if total_pkts else 0.0,
            "byte_pct": round((stats["bytes"] / total_bytes) * 100.0, 1) if total_bytes else 0.0,
        })
    for proto, stats in counts_map.items():
        if proto not in seen:
            breakdown.append({
                "protocol": proto,
                "packets": stats["packets"],
                "bytes": stats["bytes"],
                "packet_pct": round((stats["packets"] / total_pkts) * 100.0, 1) if total_pkts else 0.0,
                "byte_pct": round((stats["bytes"] / total_bytes) * 100.0, 1) if total_bytes else 0.0,
            })

    return {
        "total_packets": total_pkts,
        "total_bytes": total_bytes,
        "breakdown": breakdown,
        "trend": data["trend"],
    }


@router.get("/packets")
def list_packets(
    session_id: int | None = Query(default=None),
    protocol: str | None = Query(default=None),
    ip: str | None = Query(default=None),
    port: int | None = Query(default=None),
    flagged_only: bool = Query(default=False),
    ts_start: float | None = Query(default=None),
    ts_end: float | None = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    return duckdb_store.query_packets(
        session_id=session_id,
        protocol=protocol,
        ip=ip,
        port=port,
        flagged_only=flagged_only,
        ts_start=ts_start,
        ts_end=ts_end,
        limit=limit,
        offset=offset,
    )


@router.get("/flows")
def list_flows(
    session_id: int | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    return {"items": duckdb_store.query_flows(session_id=session_id, limit=limit, offset=offset)}
