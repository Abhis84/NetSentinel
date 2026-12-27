"""PCAP upload, sample listing, and WebSocket replay endpoints."""

from __future__ import annotations

import re
import shutil
import subprocess
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.capture import wireshark_engine as ws_eng
from backend.capture.pcap_analyzer import (
    analyze_pcap_file,
    list_pcap_files,
    resolve_pcap_path,
    save_uploaded_pcap,
)
from backend.capture.pcap_forensics import PcapAnalysisReport, run_detailed_analysis
from backend.capture.replay_engine import replay_engine
from backend.capture.sharkd_client import sharkd_pool
from backend.config import settings
from backend.database import get_db
from backend.models import CaptureSession, PacketBookmark, PcapAnalysis
from backend.schemas import ReplayStartRequest


class PersistentCommentRequest(BaseModel):
    frame_number: int = Field(..., ge=1)
    comment: str = Field(..., min_length=1, max_length=2000)
    persist_to_pcap: bool = False


class PcapEditRequest(BaseModel):
    operation: str  # slice | time_window | dedup | snaplen | strip_metadata
    range: str | None = None  # e.g. "1-100"
    start_time: str | None = None  # e.g. "2025-12-27 01:46:40"
    end_time: str | None = None
    dup_window: int = Field(default=5, ge=0, le=300)
    snaplen: int = Field(default=128, ge=40, le=65535)


class PcapMergeRequest(BaseModel):
    session_ids: list[int] = Field(..., min_length=2)

router = APIRouter(prefix="/api", tags=["pcap"])


@router.get("/pcap/files")
def get_pcap_files():
    return {"files": list_pcap_files(), "replay": replay_engine.state()}


@router.post("/pcap/upload")
async def upload_pcap(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename.")
    max_bytes = settings.max_upload_mb * 1024 * 1024
    data = await file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {settings.max_upload_mb} MB.",
        )
    try:
        stored_name, path = save_uploaded_pcap(file.filename, data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        cap_session, stats = analyze_pcap_file(
            db,
            path,
            session_name=f"Upload: {file.filename}",
            source_type="upload",
        )
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Failed to parse PCAP file: {exc}") from exc

    return {
        "session_id": cap_session.id,
        "stored_file": stored_name,
        "original_file": file.filename,
        "status": cap_session.status,
        "stats": stats,
        "packet_count": cap_session.packet_count,
        "byte_count": cap_session.byte_count,
        "flow_count": cap_session.flow_count,
        "alert_count": cap_session.alert_count,
    }


@router.post("/replay/start")
async def start_replay(payload: ReplayStartRequest):
    try:
        file_path = resolve_pcap_path(payload.file_name, payload.source)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return await replay_engine.start(
        file_path=file_path,
        speed=payload.speed,
        session_name=payload.session_name,
    )


@router.post("/replay/stop")
async def stop_replay():
    return await replay_engine.stop()


@router.get("/replay/status")
def replay_status():
    return replay_engine.state()


@router.post("/pcap/{session_id}/comment")
def annotate_pcap_frame(session_id: int, payload: PersistentCommentRequest, db: Session = Depends(get_db)):
    """Set in-session comment via sharkd setcomment, optionally saving permanently to a new .pcapng via editcap."""
    sess = db.get(CaptureSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")
    pcap_path = ws_eng.resolve_session_pcap(sess.pcap_path)

    # 1. Immediate in-session comment inside sharkd
    in_session_ok = False
    if sharkd_pool.is_available():
        sd = sharkd_pool.get_session(pcap_path)
        sd.setcomment(payload.frame_number, payload.comment)
        in_session_ok = True

    # 2. Persist bookmark row in SQLite
    bm = PacketBookmark(
        session_id=session_id,
        frame_number=payload.frame_number,
        label="Comment",
        comment=payload.comment,
        color="cyan",
    )
    db.add(bm)
    db.commit()

    # 3. Optionally bake comment permanently into a new .pcapng via editcap
    saved_file = None
    if payload.persist_to_pcap:
        editcap = shutil.which("editcap")
        if not editcap:
            raise HTTPException(status_code=503, detail="editcap not found on PATH.")
        out_name = f"commented_{uuid.uuid4().hex[:6]}.pcapng"
        out_path = (settings.upload_path / out_name).resolve()
        cmd = [
            editcap,
            "-a", f"{payload.frame_number}:{payload.comment}",
            str(pcap_path),
            str(out_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode != 0 or not out_path.is_file():
            raise HTTPException(status_code=400, detail=(proc.stderr or "editcap comment failed").strip())
        sess.pcap_path = str(out_path)
        db.commit()
        saved_file = out_name

    return {"session_id": session_id, "frame_number": payload.frame_number, "sharkd_updated": in_session_ok, "saved_file": saved_file}


@router.post("/pcap/{session_id}/edit")
def edit_pcap_capture(session_id: int, payload: PcapEditRequest, db: Session = Depends(get_db)):
    """Edit captures via editcap (slice, time_window, dedup, snaplen truncate, strip_metadata)."""
    sess = db.get(CaptureSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")
    pcap_path = ws_eng.resolve_session_pcap(sess.pcap_path)
    editcap = shutil.which("editcap")
    if not editcap:
        raise HTTPException(status_code=503, detail="editcap not found on PATH.")

    op = payload.operation.lower().strip()
    ext = ".pcap" if op == "strip_metadata" else ".pcapng"
    out_name = f"edited_{op}_{uuid.uuid4().hex[:6]}{ext}"
    out_path = (settings.upload_path / out_name).resolve()

    if op == "slice":
        if not payload.range or not re.match(r"^\d+-\d+$", payload.range.strip()):
            raise HTTPException(status_code=400, detail="Provide range like '1-100'.")
        cmd = [editcap, "-r", str(pcap_path), str(out_path), payload.range.strip()]
    elif op == "time_window":
        cmd = [editcap]
        if payload.start_time:
            cmd.extend(["-A", payload.start_time.strip()])
        if payload.end_time:
            cmd.extend(["-B", payload.end_time.strip()])
        cmd.extend([str(pcap_path), str(out_path)])
    elif op == "dedup":
        cmd = [editcap, "-D", str(payload.dup_window), str(pcap_path), str(out_path)]
    elif op == "snaplen":
        cmd = [editcap, "-s", str(payload.snaplen), str(pcap_path), str(out_path)]
    elif op == "strip_metadata":
        cmd = [editcap, "-F", "pcap", str(pcap_path), str(out_path)]
    else:
        raise HTTPException(status_code=400, detail="Unsupported operation.")

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0 or not out_path.is_file():
        raise HTTPException(status_code=400, detail=(proc.stderr or "editcap failed").strip())

    new_sess, stats = analyze_pcap_file(db, out_path, f"editcap ({op}): {sess.name}", "upload")
    return {"session_id": new_sess.id, "file_name": out_name, "operation": op, "stats": stats}


@router.post("/pcap/merge")
def merge_pcap_captures(payload: PcapMergeRequest, db: Session = Depends(get_db)):
    mergecap = shutil.which("mergecap")
    if not mergecap:
        raise HTTPException(status_code=503, detail="mergecap not found on PATH.")
    paths = []
    for sid in payload.session_ids:
        sess = db.get(CaptureSession, sid)
        if not sess:
            raise HTTPException(status_code=404, detail=f"Session #{sid} not found.")
        paths.append(str(ws_eng.resolve_session_pcap(sess.pcap_path)))

    out_name = f"merged_{uuid.uuid4().hex[:6]}.pcapng"
    out_path = (settings.upload_path / out_name).resolve()
    proc = subprocess.run([mergecap, "-w", str(out_path), *paths], capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0 or not out_path.is_file():
        raise HTTPException(status_code=400, detail=(proc.stderr or "mergecap failed").strip())
    new_sess, stats = analyze_pcap_file(db, out_path, f"Merged ({len(paths)} captures)", "upload")
    return {"session_id": new_sess.id, "file_name": out_name, "stats": stats}


@router.post("/pcap/{session_id}/analyze", response_model=PcapAnalysisReport)
def analyze_session_pcap(session_id: int, db: Session = Depends(get_db)):
    """Run non-destructive 5-section forensic & traffic-health analysis and persist summary in SQLite."""
    import json
    from sqlalchemy import select

    sess = db.get(CaptureSession, session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")
    try:
        report = run_detailed_analysis(db, sess)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Detailed analysis failed: {exc}") from exc

    existing = db.scalar(select(PcapAnalysis).where(PcapAnalysis.session_id == session_id))
    serialized = report.model_dump_json()
    if existing:
        existing.sha256 = report.integrity.sha256
        existing.file_format = report.integrity.format
        existing.report_json = serialized
    else:
        db.add(
            PcapAnalysis(
                session_id=session_id,
                sha256=report.integrity.sha256,
                file_format=report.integrity.format,
                report_json=serialized,
            )
        )
    db.commit()
    return report


@router.get("/pcap/{session_id}/analysis", response_model=PcapAnalysisReport)
def get_session_analysis(session_id: int, db: Session = Depends(get_db)):
    """Retrieve a previously persisted forensic analysis report for a capture session."""
    import json
    from sqlalchemy import select

    existing = db.scalar(select(PcapAnalysis).where(PcapAnalysis.session_id == session_id))
    if not existing:
        raise HTTPException(status_code=404, detail="No detailed analysis found for this session. POST /api/pcap/{id}/analyze first.")
    return PcapAnalysisReport(**json.loads(existing.report_json))
