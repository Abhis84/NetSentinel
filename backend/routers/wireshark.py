"""Wireshark-parity deep analysis API router powered by TShark."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.capture import wireshark_engine as ws_eng
from backend.capture import wireshark_suite as suite
from backend.capture.sharkd_client import sharkd_pool
from backend.database import get_db
from backend.models import CaptureSession, DecryptionKey, PacketBookmark


def _load_active_prefs(db: Session, session_id: int | None = None) -> dict[str, str]:
    """Return sharkd decryption prefs ONLY for keys scoped to this session_id or explicitly pinned."""
    stmt = select(DecryptionKey).where(DecryptionKey.enabled.is_(True))
    if session_id is not None:
        stmt = stmt.where((DecryptionKey.session_id == session_id) | (DecryptionKey.pin_to_profile.is_(True)))
    else:
        stmt = stmt.where(DecryptionKey.pin_to_profile.is_(True))
    keys = list(db.scalars(stmt).all())
    prefs: dict[str, str] = {}
    for k in keys:
        proto = (k.protocol or "").lower()
        ktype = (k.key_type or "").lower()
        val = (k.key_value or "").strip()
        if not val:
            continue
        if proto == "tls" and ktype == "keylog_file":
            prefs["tls.keylog_file"] = val
        elif proto == "wlan" and ktype in ("wpa-pwd", "wpa-psk", "wep"):
            prefs["wlan.enable_decryption"] = "TRUE"
        elif proto == "kerberos" and ktype == "keytab":
            prefs["kerberos.file"] = val
    return prefs

router = APIRouter(prefix="/api/wireshark", tags=["wireshark"])


class BookmarkCreate(BaseModel):
    frame_number: int = Field(..., ge=1)
    label: str = Field(default="Note", max_length=80)
    comment: str = Field(default="", max_length=2000)
    color: str = Field(default="amber", max_length=24)


def _get_session_pcap(db: Session, session_id: int | None):
    if session_id is None:
        # Pick latest session that has a PCAP file
        sess = db.scalar(
            select(CaptureSession)
            .where(CaptureSession.pcap_path.is_not(None))
            .order_by(desc(CaptureSession.started_at))
        )
    else:
        sess = db.get(CaptureSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="No capture session with a PCAP/PCAPNG file found.")
    try:
        path = ws_eng.resolve_session_pcap(sess.pcap_path)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return sess, path


@router.get("/sessions")
def list_inspectable_sessions(db: Session = Depends(get_db)):
    rows = list(
        db.scalars(
            select(CaptureSession)
            .where(CaptureSession.pcap_path.is_not(None))
            .order_by(desc(CaptureSession.started_at))
            .limit(50)
        ).all()
    )
    items = []
    for s in rows:
        available = False
        size_bytes = 0
        try:
            p = ws_eng.resolve_session_pcap(s.pcap_path)
            available = True
            size_bytes = p.stat().st_size
        except Exception:
            available = False
        if available:
            items.append({
                "id": s.id,
                "name": s.name,
                "source_type": s.source_type,
                "interface_or_file": s.interface_or_file,
                "status": s.status,
                "packet_count": s.packet_count,
                "alert_count": s.alert_count,
                "size_bytes": size_bytes,
                "started_at": s.started_at.isoformat(),
            })
    return {"items": items}


@router.get("/packets")
def filtered_packets(
    session_id: int | None = Query(default=None),
    display_filter: str | None = Query(default=None, alias="filter"),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    engine: str = Query(default="auto"),  # auto | sharkd | tshark
    db: Session = Depends(get_db),
):
    sess, pcap = _get_session_pcap(db, session_id)
    try:
        if engine != "tshark" and sharkd_pool.is_available():
            prefs = _load_active_prefs(db, sess.id)
            res = ws_eng.sharkd_query_frames(pcap, display_filter=display_filter, limit=limit, offset=offset, conf_prefs=prefs)
        else:
            res = ws_eng.query_filtered_packets(pcap, display_filter=display_filter, limit=limit, offset=offset)
            res["engine"] = "tshark"
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"session_id": sess.id, "session_name": sess.name, **res}


@router.get("/frame/{frame_number}")
def get_frame_dissection(
    frame_number: int,
    session_id: int | None = Query(default=None),
    include_bytes: bool = Query(default=True),
    db: Session = Depends(get_db),
):
    sess, pcap = _get_session_pcap(db, session_id)
    try:
        if sharkd_pool.is_available():
            prefs = _load_active_prefs(db, sess.id)
            data = ws_eng.sharkd_dissect_frame(pcap, frame_number, include_bytes=include_bytes, conf_prefs=prefs)
        else:
            data = ws_eng.dissect_frame(pcap, frame_number)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"session_id": sess.id, **data}


@router.get("/check")
def check_display_filter(
    filter: str = Query(...),
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    _sess, pcap = _get_session_pcap(db, session_id)
    sd = sharkd_pool.get_session(pcap)
    return sd.check(filter)


@router.get("/complete")
def autocomplete_field(
    field: str = Query(..., min_length=1, max_length=120),
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    _sess, pcap = _get_session_pcap(db, session_id)
    sd = sharkd_pool.get_session(pcap)
    return {"field": field, "items": sd.complete(field)[:80]}


@router.get("/pool")
def sharkd_pool_status():
    return sharkd_pool.stats()


@router.get("/status/{session_id}")
def sharkd_session_status(session_id: int, db: Session = Depends(get_db)):
    sess, pcap = _get_session_pcap(db, session_id)
    prefs = _load_active_prefs(db, sess.id)
    sd = sharkd_pool.get_session(pcap, conf_prefs=prefs)
    has_key = "tls.keylog_file" in prefs
    return {
        "session_id": sess.id,
        "engine": "sharkd",
        "decryption_badge": "Decrypted (Key Attached)" if has_key else "Encrypted (Metadata Only)",
        **sd.status_cache,
    }


@router.post("/frame/{frame_number}/comment")
def set_frame_comment(
    frame_number: int,
    comment: str = Query(..., max_length=2000),
    session_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
):
    sess, pcap = _get_session_pcap(db, session_id)
    sd = sharkd_pool.get_session(pcap)
    return {"session_id": sess.id, "frame": frame_number, **sd.setcomment(frame_number, comment)}


@router.get("/stream")
def get_follow_stream(
    session_id: int | None = Query(default=None),
    proto: str = Query(default="tcp"),
    stream_id: int = Query(default=0, ge=0),
    mode: str = Query(default="ascii"),
    db: Session = Depends(get_db),
):
    sess, pcap = _get_session_pcap(db, session_id)
    try:
        data = ws_eng.follow_stream(pcap, proto=proto, stream_id=stream_id, mode=mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"session_id": sess.id, **data}


@router.get("/expert")
def expert(session_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    sess, pcap = _get_session_pcap(db, session_id)
    return {"session_id": sess.id, **ws_eng.get_expert_info(pcap)}


@router.get("/protocol-hierarchy")
def protocol_hierarchy(session_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    sess, pcap = _get_session_pcap(db, session_id)
    return {"session_id": sess.id, "items": ws_eng.get_protocol_hierarchy(pcap)}


@router.get("/conversations")
def conversations(
    session_id: int | None = Query(default=None),
    proto: str = Query(default="tcp"),
    db: Session = Depends(get_db),
):
    sess, pcap = _get_session_pcap(db, session_id)
    try:
        items = ws_eng.get_conversations(pcap, proto=proto)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"session_id": sess.id, "proto": proto, "items": items}


@router.get("/endpoints")
def endpoints(
    session_id: int | None = Query(default=None),
    proto: str = Query(default="ip"),
    db: Session = Depends(get_db),
):
    sess, pcap = _get_session_pcap(db, session_id)
    try:
        items = ws_eng.get_endpoints(pcap, proto=proto)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"session_id": sess.id, "proto": proto, "items": items}


@router.get("/objects")
def extracted_objects(session_id: int | None = Query(default=None), db: Session = Depends(get_db)):
    sess, pcap = _get_session_pcap(db, session_id)
    return {"session_id": sess.id, **ws_eng.extract_app_objects(pcap)}


@router.get("/download/{session_id}")
def download_session_pcap(session_id: int, db: Session = Depends(get_db)):
    _sess, pcap = _get_session_pcap(db, session_id)
    return FileResponse(
        path=str(pcap),
        media_type="application/vnd.tcpdump.pcap",
        filename=pcap.name,
    )


@router.get("/bookmarks/{session_id}")
def list_bookmarks(session_id: int, db: Session = Depends(get_db)):
    rows = list(
        db.scalars(
            select(PacketBookmark)
            .where(PacketBookmark.session_id == session_id)
            .order_by(PacketBookmark.frame_number)
        ).all()
    )
    return {
        "items": [
            {
                "id": b.id,
                "session_id": b.session_id,
                "frame_number": b.frame_number,
                "label": b.label,
                "comment": b.comment,
                "color": b.color,
                "created_at": b.created_at.isoformat(),
            }
            for b in rows
        ]
    }


@router.post("/bookmarks/{session_id}")
def create_bookmark(session_id: int, payload: BookmarkCreate, db: Session = Depends(get_db)):
    sess = db.get(CaptureSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")
    bm = PacketBookmark(
        session_id=session_id,
        frame_number=payload.frame_number,
        label=payload.label,
        comment=payload.comment,
        color=payload.color,
    )
    db.add(bm)
    db.commit()
    db.refresh(bm)
    return {
        "id": bm.id,
        "session_id": bm.session_id,
        "frame_number": bm.frame_number,
        "label": bm.label,
        "comment": bm.comment,
        "color": bm.color,
        "created_at": bm.created_at.isoformat(),
    }


@router.delete("/bookmarks/{bookmark_id}")
def delete_bookmark(bookmark_id: int, db: Session = Depends(get_db)):
    bm = db.get(PacketBookmark, bookmark_id)
    if not bm:
        raise HTTPException(status_code=404, detail="Bookmark not found.")
    db.delete(bm)
    db.commit()
    return {"deleted": bookmark_id}
