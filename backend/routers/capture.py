"""Live capture interface listing, start/stop, and session history."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.capture.live_capture import live_capture_manager
from backend.database import get_db
from backend.models import CaptureSession
from backend.schemas import CaptureStartRequest, SessionOut

router = APIRouter(prefix="/api/capture", tags=["capture"])


@router.get("/interfaces")
def list_interfaces():
    info = live_capture_manager.get_interfaces()
    return {
        **info,
        "capture_state": live_capture_manager.state(),
    }


@router.get("/status")
def capture_status():
    return live_capture_manager.state()


@router.post("/start")
def start_capture(payload: CaptureStartRequest):
    try:
        return live_capture_manager.start(
            interface=payload.interface,
            interfaces=payload.interfaces,
            filters=payload.filters,
            session_name=payload.session_name,
            bpf_filter=payload.bpf_filter,
            compress=payload.compress,
            ring_filesize_kb=payload.ring_filesize_kb,
            ring_files=payload.ring_files,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to start capture: {exc}") from exc


@router.post("/stop")
def stop_capture():
    return live_capture_manager.stop()


@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(CaptureSession).order_by(desc(CaptureSession.started_at)).limit(50)).all())
    return [
        SessionOut(
            id=s.id,
            name=s.name,
            source_type=s.source_type,
            interface_or_file=s.interface_or_file,
            status=s.status,
            speed_multiplier=s.speed_multiplier,
            packet_count=s.packet_count,
            byte_count=s.byte_count,
            flow_count=s.flow_count,
            alert_count=s.alert_count,
            started_at=s.started_at,
            ended_at=s.ended_at,
            error_message=s.error_message,
        )
        for s in rows
    ]
