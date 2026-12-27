"""Shared pytest fixtures using an isolated temporary SQLite database."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.config import settings
from backend.database import Base, create_sqlite_engine, get_db
from backend.duckdb_store import duckdb_store
from backend.main import app


@pytest.fixture()
def temp_db_session(tmp_path: Path):
    db_file = tmp_path / "test_netsentinel.db"
    duck_file = tmp_path / "test_netsentinel.duckdb"
    prev_duck = duckdb_store._get_path()
    duckdb_store.reconfigure(duck_file)
    test_engine = create_sqlite_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        test_engine.dispose()
        duckdb_store.reconfigure(prev_duck)


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "api_test.db"
    duck_file = tmp_path / "api_test.duckdb"
    export_dir = tmp_path / "exports"
    upload_dir = tmp_path / "uploads"
    export_dir.mkdir(exist_ok=True)
    upload_dir.mkdir(exist_ok=True)

    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "duckdb_path", str(duck_file))
    monkeypatch.setattr(settings, "export_dir", str(export_dir))
    monkeypatch.setattr(settings, "upload_dir", str(upload_dir))
    prev_duck = duckdb_store._get_path()
    duckdb_store.reconfigure(duck_file)

    test_engine = create_sqlite_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False)

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as tc:
            yield tc
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
        duckdb_store.reconfigure(prev_duck)
