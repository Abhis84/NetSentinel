"""Phase 1 tests: DuckDB 100k+ query latency, SQLite WAL truncation, zstd compression, quotas, and token auth."""

from __future__ import annotations

import shutil
import time
from pathlib import Path

from backend.config import settings
from backend.database import checkpoint_wal, create_sqlite_engine, Base
from backend.duckdb_store import DuckDBPacketStore
from backend.storage_manager import compress_pcap_to_zst, enforce_storage_quotas


def test_duckdb_indexes_and_filters_100k_under_50ms(tmp_path: Path):
    store = DuckDBPacketStore(tmp_path / "bench.duckdb")
    base_ts = 1766800000.0
    n = 100_000
    rows = [
        {
            "session_id": 1,
            "frame_no": i + 1,
            "ts": base_ts + (i * 0.003),
            "src_ip": f"10.0.{(i >> 8) & 0xFF}.{i & 0xFF}",
            "dst_ip": "192.168.1.8" if i % 10 == 0 else "172.217.116.4",
            "src_port": 40000 + (i % 1000),
            "dst_port": 443 if i % 3 == 0 else 53,
            "proto": "TLS" if i % 3 == 0 else "DNS",
            "tcp_flags": "SA" if i % 5 == 0 else "A",
            "length": 66 + (i % 1200),
            "info": "bench",
            "dns_query": None,
            "dns_qtype": None,
            "dns_rcode": None,
            "pcap_file": "bench.pcapng.zst",
            "byte_offset": i * 64,
            "process_name": "python3",
            "pid": 1234,
            "is_flagged": (i % 500 == 0),
        }
        for i in range(n)
    ]
    store.insert_packet_headers(rows)
    assert store.total_packet_count() == n

    t0 = time.perf_counter()
    res = store.query_packets(session_id=1, ip="192.168.1.8", port=443, limit=100)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert res["total"] > 1000
    assert elapsed_ms < 50.0, f"DuckDB filter took {elapsed_ms:.2f} ms (expected < 50 ms)"
    store.close()


def test_wal_checkpoint_truncates_under_1mb(tmp_path: Path):
    db_file = tmp_path / "wal_check.db"
    eng = create_sqlite_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(eng)
    res = checkpoint_wal(eng, mode="TRUNCATE")
    wal_file = Path(f"{db_file}-wal")
    wal_size = wal_file.stat().st_size if wal_file.exists() else 0
    assert res["busy"] == 0
    assert wal_size < 1024 * 1024
    eng.dispose()


def test_zstd_compress_and_quota_pruning(tmp_path: Path, monkeypatch):
    live_dir = tmp_path / "live"
    live_dir.mkdir()
    monkeypatch.setattr(settings, "live_capture_dir", str(live_dir))
    monkeypatch.setattr(settings, "max_capture_storage_mb", 1)
    monkeypatch.setattr(settings, "retention_days", 7)

    src = Path("data/samples/benign_traffic.pcap")
    dst = live_dir / "seg_001.pcapng"
    shutil.copy2(src, dst)
    orig_size = dst.stat().st_size
    zst = compress_pcap_to_zst(dst, remove_source=True)
    if shutil.which("zstd"):
        assert zst.suffix == ".zst"
        assert zst.exists() and not dst.exists()
        assert zst.stat().st_size < orig_size

    # Create two dummy >1MB files to trigger quota pruning
    old_f = live_dir / "old_seg.pcapng.zst"
    new_f = live_dir / "new_seg.pcapng.zst"
    old_f.write_bytes(b"0" * (900 * 1024))
    time.sleep(0.02)
    new_f.write_bytes(b"1" * (900 * 1024))
    res = enforce_storage_quotas(active_paths={new_f})
    assert "old_seg.pcapng.zst" in res["removed_files"]
    assert new_f.exists()


def test_optional_token_auth_middleware(client, monkeypatch):
    monkeypatch.setattr(settings, "api_token", "super-secret-pin-42")
    # Unauthenticated read works
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/health").json()["auth_required"] is True

    # Unauthenticated mutating endpoints blocked with 401
    assert client.post("/api/capture/stop").status_code == 401
    assert client.put("/api/suite/coloring-rules", json={"content": "[]"}).status_code == 401

    # Valid X-API-Token allowed
    ok = client.post("/api/capture/stop", headers={"X-API-Token": "super-secret-pin-42"})
    assert ok.status_code == 200
