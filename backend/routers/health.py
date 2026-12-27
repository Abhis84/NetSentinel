"""Health check endpoint reporting TShark and ML status."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.capture.live_capture import live_capture_manager
from backend.capture.packet_parser import check_tshark_status
from backend.capture.replay_engine import replay_engine
from backend.config import settings
from backend.database import checkpoint_wal, get_db
from backend.duckdb_store import duckdb_store
from backend.engine.ml_detector import ml_detector
from backend.storage_manager import disk_usage_stats, enforce_storage_quotas
from backend.ws_manager import ws_manager

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    tshark = check_tshark_status(settings.default_tshark_path)
    ml_info = ml_detector.status()
    return {
        "status": "ok" if db_ok else "degraded",
        "database": {"connected": db_ok, "path": str(settings.db_file)},
        "storage": {
            **disk_usage_stats(),
            "duckdb_packets": duckdb_store.total_packet_count(),
            "persist_raw_packets_in_sqlite": settings.persist_raw_packets_in_sqlite,
        },
        "auth_required": bool((settings.api_token or "").strip()),
        "tshark": {
            "available": tshark["available"],
            "version": tshark["version"],
            "live_capture_ready": tshark["live_capture_ready"],
            "message": tshark["message"],
        },
        "ml_model": {
            "loaded": ml_info["loaded"],
            "dataset_source": ml_info["metrics"].get("dataset_source"),
            "is_synthetic": ml_info["metrics"].get("is_synthetic", True),
            "rf_f1_macro": ml_info["metrics"].get("rf_f1_macro"),
        },
        "capture": live_capture_manager.state(),
        "replay": replay_engine.state(),
        "ws_clients": ws_manager.client_count,
    }


@router.post("/maintenance/checkpoint")
def trigger_checkpoint():
    """Force SQLite WAL TRUNCATE checkpoint & enforce capture disk quotas."""
    wal_res = checkpoint_wal(mode="TRUNCATE")
    quota_res = enforce_storage_quotas(active_paths=live_capture_manager.active_file_paths())
    return {"wal_checkpoint": wal_res, "quota_cleanup": quota_res, "storage": disk_usage_stats()}
