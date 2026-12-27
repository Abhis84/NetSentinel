"""Report export and history endpoints (CSV, JSON, PDF with HTML fallback)."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.models import ExportLog
from backend.reporting.report_generator import generate_report

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.post("/export")
def export_report(
    format: str = Query(..., description="csv | json | pdf"),
    session_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    try:
        log_entry, media_type = generate_report(
            db,
            fmt=format,
            session_id=session_id,
            severity=severity,
            status=status,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Export failed: {exc}") from exc

    return FileResponse(
        path=log_entry.file_path,
        media_type=media_type,
        filename=log_entry.file_name,
        headers={"X-NetSentinel-Export-Id": str(log_entry.id), "X-NetSentinel-Format": log_entry.format},
    )


@router.get("/history")
def export_history(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(ExportLog).order_by(desc(ExportLog.created_at)).limit(50)).all())
    return {
        "items": [
            {
                "id": r.id,
                "session_id": r.session_id,
                "format": r.format,
                "file_name": r.file_name,
                "file_size_bytes": r.file_size_bytes,
                "record_count": r.record_count,
                "filters": json.loads(r.filters_json or "{}"),
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/download/{export_id}")
def download_export(export_id: int, db: Session = Depends(get_db)):
    entry = db.get(ExportLog, export_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Export record not found.")
    file_path = Path(entry.file_path).resolve()
    if file_path.parent != settings.export_path.resolve() or not file_path.is_file():
        raise HTTPException(status_code=404, detail="Export file is no longer available on disk.")
    media_map = {
        "csv": "text/csv",
        "json": "application/json",
        "pdf": "application/pdf",
        "html": "text/html",
    }
    return FileResponse(
        path=str(file_path),
        media_type=media_map.get(entry.format, "application/octet-stream"),
        filename=entry.file_name,
    )
