"""Suspicious IP profiling, top talkers, and allowlist/watchlist tagging endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import SuspiciousIP
from backend.schemas import IPPatchRequest, SuspiciousIPOut

router = APIRouter(prefix="/api/ips", tags=["ips"])


def _to_ip_out(item: SuspiciousIP) -> SuspiciousIPOut:
    try:
        ports = json.loads(item.targeted_ports_json or "[]")
    except json.JSONDecodeError:
        ports = []
    try:
        threats = json.loads(item.threat_types_json or "{}")
    except json.JSONDecodeError:
        threats = {}
    return SuspiciousIPOut(
        ip=item.ip,
        ip_scope=item.ip_scope,
        risk_score=item.risk_score,
        alert_count=item.alert_count,
        total_packets=item.total_packets,
        total_bytes=item.total_bytes,
        targeted_ports=ports,
        threat_types=threats,
        tag=item.tag,
        analyst_notes=item.analyst_notes,
        first_seen=item.first_seen,
        last_seen=item.last_seen,
    )


@router.get("")
def list_ips(
    tag: str | None = Query(default=None),
    scope: str | None = Query(default=None),
    min_risk: float = Query(default=0.0, ge=0.0, le=100.0),
    sort: str = Query(default="risk"),  # risk | packets | alerts | last_seen
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    stmt = select(SuspiciousIP).where(SuspiciousIP.risk_score >= min_risk)
    if tag and tag != "all":
        stmt = stmt.where(SuspiciousIP.tag == tag)
    if scope and scope != "all":
        stmt = stmt.where(SuspiciousIP.ip_scope == scope)

    order_col = {
        "risk": desc(SuspiciousIP.risk_score),
        "packets": desc(SuspiciousIP.total_packets),
        "alerts": desc(SuspiciousIP.alert_count),
        "last_seen": desc(SuspiciousIP.last_seen),
    }.get(sort, desc(SuspiciousIP.risk_score))

    rows = list(db.scalars(stmt.order_by(order_col, desc(SuspiciousIP.alert_count)).limit(limit)).all())
    talkers = list(db.scalars(select(SuspiciousIP).order_by(desc(SuspiciousIP.total_bytes)).limit(8)).all())
    return {
        "items": [_to_ip_out(r).model_dump(mode="json") for r in rows],
        "top_talkers": [_to_ip_out(r).model_dump(mode="json") for r in talkers],
    }


@router.patch("/{ip_address:path}", response_model=SuspiciousIPOut)
def patch_ip(ip_address: str, payload: IPPatchRequest, db: Session = Depends(get_db)):
    item = db.get(SuspiciousIP, ip_address)
    if not item:
        raise HTTPException(status_code=404, detail="IP profile not found.")
    if payload.tag is not None:
        item.tag = payload.tag
    if payload.analyst_notes is not None:
        item.analyst_notes = payload.analyst_notes
    db.commit()
    db.refresh(item)
    return _to_ip_out(item)
