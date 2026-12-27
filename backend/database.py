"""SQLite database setup with WAL mode enabled."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import settings


class Base(DeclarativeBase):
    """Declarative base for all NetSentinel ORM models."""


def _configure_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.execute("PRAGMA busy_timeout=5000;")
    cursor.close()


def create_sqlite_engine(database_url: str | None = None) -> Engine:
    url = database_url or f"sqlite:///{settings.db_file}"
    engine = create_engine(
        url,
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
        pool_pre_ping=True,
    )
    if url.startswith("sqlite"):
        event.listen(engine, "connect", _configure_sqlite_pragmas)
    return engine


engine = create_sqlite_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db(target_engine: Engine | None = None) -> None:
    """Create all tables if they do not exist and apply lightweight additive migrations."""
    from sqlalchemy import text
    from backend import models  # noqa: F401  Ensure ORM models are registered

    eng = target_engine or engine
    Base.metadata.create_all(bind=eng)
    # Safe additive column migration for existing SQLite databases
    with eng.begin() as conn:
        cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(capture_sessions)")).fetchall()
        }
        if "pcap_path" not in cols:
            conn.execute(text("ALTER TABLE capture_sessions ADD COLUMN pcap_path VARCHAR(512)"))

        bm_cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(packet_bookmarks)")).fetchall()
        }
        if "emoji" not in bm_cols:
            conn.execute(text("ALTER TABLE packet_bookmarks ADD COLUMN emoji VARCHAR(16)"))
        if "url" not in bm_cols:
            conn.execute(text("ALTER TABLE packet_bookmarks ADD COLUMN url VARCHAR(512)"))

        alert_cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(alerts)")).fetchall()
        }
        if "count" not in alert_cols:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN count INTEGER NOT NULL DEFAULT 1"))
        if "first_seen" not in alert_cols:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN first_seen DATETIME"))
        if "last_seen" not in alert_cols:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN last_seen DATETIME"))
        if "mitre_tactic" not in alert_cols:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN mitre_tactic VARCHAR(64) NOT NULL DEFAULT 'Discovery'"))
        if "mitre_technique_id" not in alert_cols:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN mitre_technique_id VARCHAR(32) NOT NULL DEFAULT 'T1046'"))
        if "ja4" not in alert_cols:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN ja4 VARCHAR(64)"))
        if "ja4s" not in alert_cols:
            conn.execute(text("ALTER TABLE alerts ADD COLUMN ja4s VARCHAR(64)"))

        dk_cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(decryption_keys)")).fetchall()
        }
        if "session_id" not in dk_cols:
            conn.execute(text("ALTER TABLE decryption_keys ADD COLUMN session_id INTEGER"))
        if "pin_to_profile" not in dk_cols:
            conn.execute(text("ALTER TABLE decryption_keys ADD COLUMN pin_to_profile BOOLEAN NOT NULL DEFAULT 0"))
        if "auto_clear_on_session_end" not in dk_cols:
            conn.execute(text("ALTER TABLE decryption_keys ADD COLUMN auto_clear_on_session_end BOOLEAN NOT NULL DEFAULT 1"))


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def checkpoint_wal(target_engine: Engine | None = None, mode: str = "TRUNCATE") -> dict[str, int]:
    """Force SQLite WAL checkpoint (default TRUNCATE) so netsentinel.db-wal stays tiny."""
    from sqlalchemy import text

    eng = target_engine or engine
    safe_mode = mode.upper() if mode.upper() in ("PASSIVE", "FULL", "RESTART", "TRUNCATE") else "TRUNCATE"
    with eng.begin() as conn:
        row = conn.execute(text(f"PRAGMA wal_checkpoint({safe_mode});")).fetchone()
    if row and len(row) >= 3:
        return {"busy": int(row[0]), "log_frames": int(row[1]), "checkpointed": int(row[2])}
    return {"busy": 0, "log_frames": 0, "checkpointed": 0}


@contextmanager
def session_scope() -> Generator[Session, None, None]:
    """Context manager for background threads/workers writing to SQLite."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
