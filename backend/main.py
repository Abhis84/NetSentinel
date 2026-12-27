"""NetSentinel FastAPI entry point with WAL checkpointing, storage quota pruning, and optional token auth."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select

from backend.capture.live_capture import live_capture_manager
from backend.capture.replay_engine import replay_engine
from backend.capture.sharkd_client import sharkd_pool
from backend.config import BASE_DIR, settings
from backend.database import checkpoint_wal, init_db, session_scope
from backend.duckdb_store import duckdb_store
from backend.engine.ml_detector import ml_detector
from backend.models import ModelRun
from backend.routers import alerts, capture, dashboard, health, intel, ips, ml, pcap, reports, suite, wireshark, ws
from backend.security import OptionalTokenAuthMiddleware
from backend.storage_manager import enforce_storage_quotas
from backend.ws_manager import ws_manager


async def _wal_checkpoint_loop() -> None:
    interval = max(30, int(settings.wal_checkpoint_interval_seconds))
    while True:
        await asyncio.sleep(interval)
        try:
            await asyncio.to_thread(checkpoint_wal, None, "TRUNCATE")
        except Exception:
            pass


async def _storage_cleanup_loop() -> None:
    interval = max(60, int(settings.cleanup_interval_seconds))
    while True:
        await asyncio.sleep(interval)
        try:
            active = live_capture_manager.active_file_paths()
            await asyncio.to_thread(enforce_storage_quotas, active)
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ws_manager.bind_loop(asyncio.get_running_loop())
    init_db()
    ml_detector.ensure_loaded(auto_train=True)
    with session_scope() as db:
        count = db.scalar(select(func.count(ModelRun.id))) or 0
        if count == 0 and ml_detector.metrics:
            ml.persist_model_run(db, ml_detector.metrics, notes="Initial bootstrap model loaded on startup.")

    # Kick off periodic WAL checkpointing and storage quota retention pruning
    wal_task = asyncio.create_task(_wal_checkpoint_loop())
    cleanup_task = asyncio.create_task(_storage_cleanup_loop())
    try:
        yield
    finally:
        wal_task.cancel()
        cleanup_task.cancel()
        if replay_engine.is_running():
            await replay_engine.stop()
        if live_capture_manager.is_running():
            live_capture_manager.stop()
        try:
            checkpoint_wal(mode="TRUNCATE")
        except Exception:
            pass
        sharkd_pool.close_all()
        duckdb_store.close()


app = FastAPI(
    title="NetSentinel NIDS API",
    description="Defensive AI-Powered Network Intrusion Detection System",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(OptionalTokenAuthMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(capture.router)
app.include_router(pcap.router)
app.include_router(dashboard.router)
app.include_router(alerts.router)
app.include_router(intel.router)
app.include_router(ips.router)
app.include_router(ml.router)
app.include_router(reports.router)
app.include_router(wireshark.router)
app.include_router(suite.router)
app.include_router(ws.router)

FRONTEND_DIST = BASE_DIR / "frontend" / "dist"
if (FRONTEND_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets")


@app.get("/")
def root():
    index_file = FRONTEND_DIST / "index.html"
    if index_file.is_file():
        return FileResponse(str(index_file))
    return {
        "name": "NetSentinel NIDS API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/api/health",
    }
