"""Threat Intelligence (MAC OUI vendors, IP reputation feeds) & 24-hour Baseline Mode endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.engine.threat_intel import baseline_learner, threat_intel
from backend.models import NetworkAsset

router = APIRouter(prefix="/api/intel", tags=["intel"])


class AssetIn(BaseModel):
    ip: str
    mac: str | None = None
    hostname: str | None = None
    discovery_source: str = "ARP"


@router.get("/assets")
def list_assets(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(NetworkAsset).order_by(desc(NetworkAsset.last_seen))).all())
    return {
        "items": [
            {
                "ip": a.ip,
                "mac": a.mac,
                "vendor": a.vendor,
                "hostname": a.hostname,
                "discovery_source": a.discovery_source,
                "is_new": a.is_new,
                "tag": a.tag,
                "first_seen": a.first_seen.isoformat(),
                "last_seen": a.last_seen.isoformat(),
            }
            for a in rows
        ],
        "new_count": sum(1 for a in rows if a.is_new),
    }


@router.post("/assets")
def upsert_asset(payload: AssetIn, db: Session = Depends(get_db)):
    vendor = threat_intel.lookup_mac_vendor(payload.mac)
    now = datetime.now(timezone.utc)
    asset = db.get(NetworkAsset, payload.ip)
    if asset is None:
        asset = NetworkAsset(
            ip=payload.ip,
            mac=payload.mac,
            vendor=vendor,
            hostname=payload.hostname,
            discovery_source=payload.discovery_source,
            is_new=True,
            first_seen=now,
            last_seen=now,
        )
        db.add(asset)
    else:
        if payload.mac:
            asset.mac = payload.mac
            asset.vendor = vendor
        if payload.hostname:
            asset.hostname = payload.hostname
        asset.last_seen = now
    db.commit()
    db.refresh(asset)
    return {"ip": asset.ip, "mac": asset.mac, "vendor": asset.vendor, "is_new": asset.is_new}


@router.post("/assets/{ip_address}/acknowledge")
def acknowledge_asset(ip_address: str, db: Session = Depends(get_db)):
    asset = db.get(NetworkAsset, ip_address)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found.")
    asset.is_new = False
    asset.tag = "known"
    db.commit()
    return {"ip": asset.ip, "is_new": False, "tag": "known"}


class IPFeedUpload(BaseModel):
    source: str = Field(default="custom_feed", max_length=64)
    score: int = Field(default=85, ge=1, le=100)
    text: str = Field(..., min_length=1)


class BaselineToggle(BaseModel):
    enabled: bool


class SensitivityUpdate(BaseModel):
    sensitivity: str  # relaxed | balanced | strict


@router.get("/stats")
def intel_stats():
    return {
        "threat_intel": threat_intel.stats(),
        "baseline": baseline_learner.status(),
    }


@router.get("/mac/{mac_address}")
def lookup_mac(mac_address: str):
    return {"mac": mac_address, "vendor": threat_intel.lookup_mac_vendor(mac_address)}


@router.get("/ip/{ip_address}")
def lookup_ip(ip_address: str):
    hit = threat_intel.lookup_ip_reputation(ip_address)
    return {"ip": ip_address, "flagged": hit is not None, "match": hit}


@router.post("/feed")
def import_ip_feed(payload: IPFeedUpload):
    count = threat_intel.load_ip_feed_text(payload.text, source=payload.source, score=payload.score)
    return {"imported": count, "source": payload.source}


@router.post("/baseline/toggle")
def toggle_baseline(payload: BaselineToggle):
    return baseline_learner.toggle(payload.enabled)


@router.post("/baseline/sensitivity")
def set_sensitivity(payload: SensitivityUpdate):
    try:
        return baseline_learner.set_sensitivity(payload.sensitivity)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
