"""Alerts queue and analyst triage endpoints."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.engine.remediation import build_remediation, dispatch_webhook
from backend.models import Alert, Flow
from backend.schemas import AlertOut, AlertPatchRequest
from pydantic import BaseModel

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class WebhookRequest(BaseModel):
    webhook_url: str
    kind: str = "generic"  # generic | slack | discord


def _to_alert_out(a: Alert) -> AlertOut:
    try:
        evidence = json.loads(a.evidence_json or "{}")
    except json.JSONDecodeError:
        evidence = {}
    return AlertOut(
        id=a.id,
        session_id=a.session_id,
        flow_id=a.flow_id,
        timestamp=a.timestamp,
        alert_type=a.alert_type,
        severity=a.severity,
        src_ip=a.src_ip,
        dst_ip=a.dst_ip,
        dst_port=a.dst_port,
        detection_source=a.detection_source,
        rf_prediction=a.rf_prediction,
        rf_confidence=a.rf_confidence,
        if_anomaly_score=a.if_anomaly_score,
        composite_score=a.composite_score,
        title=a.title,
        explanation=a.explanation,
        evidence=evidence,
        status=a.status,
        analyst_notes=a.analyst_notes,
        count=int(getattr(a, "count", 1) or 1),
        first_seen=getattr(a, "first_seen", a.timestamp),
        last_seen=getattr(a, "last_seen", a.timestamp),
        mitre_tactic=getattr(a, "mitre_tactic", "Discovery") or "Discovery",
        mitre_technique_id=getattr(a, "mitre_technique_id", "T1046") or "T1046",
        ja4=getattr(a, "ja4", None),
        ja4s=getattr(a, "ja4s", None),
        updated_at=a.updated_at,
    )


@router.get("")
def list_alerts(
    session_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    alert_type: str | None = Query(default=None),
    src_ip: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    filters = []
    if session_id:
        filters.append(Alert.session_id == session_id)
    if severity and severity != "all":
        filters.append(Alert.severity == severity)
    if status and status != "all":
        filters.append(Alert.status == status)
    if alert_type and alert_type != "all":
        filters.append(Alert.alert_type == alert_type)
    if src_ip:
        filters.append(Alert.src_ip.like(f"%{src_ip.strip()}%"))
    if search:
        pat = f"%{search.strip()}%"
        filters.append(or_(Alert.title.like(pat), Alert.explanation.like(pat), Alert.src_ip.like(pat)))

    stmt = select(Alert)
    count_stmt = select(func.count(Alert.id))
    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = db.scalar(count_stmt) or 0
    rows = list(db.scalars(stmt.order_by(desc(Alert.timestamp), desc(Alert.id)).offset(offset).limit(limit)).all())
    return {"total": int(total), "items": [_to_alert_out(a).model_dump(mode="json") for a in rows]}


@router.get("/export/eve-json")
def export_eve_json(session_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    """Export alerts in Suricata-compatible EVE JSON (NDJSON) format for SIEM ingestion."""
    from fastapi.responses import PlainTextResponse

    stmt = select(Alert).order_by(desc(Alert.timestamp))
    if session_id:
        stmt = stmt.where(Alert.session_id == session_id)
    rows = list(db.scalars(stmt).all())
    sev_to_num = {"Critical": 1, "High": 1, "Medium": 2, "Low": 3}
    lines = []
    for a in rows:
        event = {
            "timestamp": a.timestamp.isoformat(),
            "event_type": "alert",
            "src_ip": a.src_ip,
            "dest_ip": a.dst_ip or "",
            "dest_port": a.dst_port,
            "proto": "TCP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 9000000 + int(a.id),
                "rev": int(getattr(a, "count", 1) or 1),
                "signature": a.title,
                "category": f"{a.mitre_tactic} ({a.mitre_technique_id})",
                "severity": sev_to_num.get(a.severity, 2),
                "metadata": {
                    "mitre_tactic": [a.mitre_tactic],
                    "mitre_technique_id": [a.mitre_technique_id],
                    "detection_source": [a.detection_source],
                    "composite_score": [str(a.composite_score)],
                    "count": [str(getattr(a, "count", 1) or 1)],
                },
            },
        }
        lines.append(json.dumps(event))
    return PlainTextResponse(
        content="\n".join(lines) + ("\n" if lines else ""),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="netsentinel_eve.json"'},
    )


@router.get("/{alert_id}")
def get_alert_detail(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    flow_data = None
    if alert.flow_id:
        flow = db.get(Flow, alert.flow_id)
        if flow:
            flow_data = {
                "id": flow.id,
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "protocol": flow.protocol,
                "packet_count": flow.packet_count,
                "byte_count": flow.byte_count,
                "duration_ms": flow.duration_ms,
                "features": json.loads(flow.features_json or "{}"),
                "rule_hits": json.loads(flow.rule_hits_json or "[]"),
            }
    return {
        "alert": _to_alert_out(alert).model_dump(mode="json"),
        "flow": flow_data,
        "remediation": build_remediation(alert.src_ip, alert.alert_type),
    }


@router.post("/{alert_id}/webhook")
async def send_alert_webhook(alert_id: int, payload: WebhookRequest, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    try:
        res = await dispatch_webhook(
            payload.webhook_url,
            _to_alert_out(alert).model_dump(mode="json"),
            kind=payload.kind,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return res


@router.patch("/{alert_id}", response_model=AlertOut)
def patch_alert(alert_id: int, payload: AlertPatchRequest, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    if payload.status is not None:
        alert.status = payload.status
    if payload.analyst_notes is not None:
        alert.analyst_notes = payload.analyst_notes
    alert.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(alert)
    return _to_alert_out(alert)
