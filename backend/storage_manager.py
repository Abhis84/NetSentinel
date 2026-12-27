"""Storage quota enforcement, retention pruning, and zstd capture compression helpers."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from backend.config import settings
from backend.duckdb_store import duckdb_store


def compress_pcap_to_zst(pcap_file: Path, remove_source: bool = True) -> Path:
    """Compress a completed .pcapng/.pcap file using zstd CLI (returns .zst path or original if unavailable)."""
    if not pcap_file.is_file() or pcap_file.suffix == ".zst":
        return pcap_file
    zstd_bin = shutil.which("zstd")
    if not zstd_bin:
        return pcap_file
    out_file = pcap_file.with_name(f"{pcap_file.name}.zst")
    cmd = [zstd_bin, "-q", "-f"]
    if remove_source:
        cmd.append("--rm")
    cmd.extend([str(pcap_file), "-o", str(out_file)])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode == 0 and out_file.is_file():
        return out_file
    return pcap_file


def decompress_zst_temp(zst_file: Path, dest_dir: Path) -> Path:
    """Decompress a .pcapng.zst file into dest_dir when tools require random-access files."""
    zstd_bin = shutil.which("zstd")
    if not zstd_bin:
        raise RuntimeError("zstd binary required to decompress .pcapng.zst capture files.")
    out_path = dest_dir / zst_file.name.removesuffix(".zst")
    proc = subprocess.run([zstd_bin, "-d", "-f", "-q", str(zst_file), "-o", str(out_path)], capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode != 0 or not out_path.is_file():
        raise RuntimeError((proc.stderr or "zstd decompression failed").strip())
    return out_path


def disk_usage_stats() -> dict[str, Any]:
    live_dir = settings.live_capture_path
    live_bytes = sum(f.stat().st_size for f in live_dir.glob("*") if f.is_file())
    db_file = settings.db_file
    wal_file = Path(f"{db_file}-wal")
    duck_file = settings.duckdb_file
    return {
        "sqlite_db_bytes": db_file.stat().st_size if db_file.is_file() else 0,
        "sqlite_wal_bytes": wal_file.stat().st_size if wal_file.is_file() else 0,
        "duckdb_bytes": duck_file.stat().st_size if duck_file.is_file() else 0,
        "live_capture_bytes": live_bytes,
        "live_capture_mb": round(live_bytes / (1024 * 1024), 2),
        "max_capture_storage_mb": settings.max_capture_storage_mb,
        "retention_days": settings.retention_days,
    }


def enforce_storage_quotas(active_paths: set[Path] | None = None) -> dict[str, Any]:
    """Prune oldest live capture files & DuckDB index rows exceeding RETENTION_DAYS or MAX_CAPTURE_STORAGE_MB."""
    live_dir = settings.live_capture_path
    protected = {p.resolve() for p in (active_paths or set())}
    now = time.time()
    cutoff = now - max(1, settings.retention_days) * 86400.0
    max_bytes = max(1, settings.max_capture_storage_mb) * 1024 * 1024

    files = sorted(
        [f for f in live_dir.glob("*.pcap*") if f.is_file()],
        key=lambda f: f.stat().st_mtime,
    )
    removed_files: list[str] = []
    pruned_rows = 0

    # 1. Retention age pruning
    remaining: list[Path] = []
    for f in files:
        if f.resolve() in protected:
            remaining.append(f)
            continue
        if f.stat().st_mtime < cutoff:
            try:
                pruned_rows += duckdb_store.prune_pcap_file(f.name)
                f.unlink(missing_ok=True)
                removed_files.append(f.name)
            except OSError:
                remaining.append(f)
        else:
            remaining.append(f)

    # 2. Max storage quota pruning (oldest first)
    total_size = sum(f.stat().st_size for f in remaining if f.is_file())
    for f in remaining:
        if total_size <= max_bytes:
            break
        if f.resolve() in protected:
            continue
        try:
            sz = f.stat().st_size
            pruned_rows += duckdb_store.prune_pcap_file(f.name)
            f.unlink(missing_ok=True)
            total_size -= sz
            removed_files.append(f.name)
        except OSError:
            pass

    # 3. Prune expired DuckDB rows
    pruned_rows += duckdb_store.prune_older_than(cutoff)

    return {
        "removed_files": removed_files,
        "pruned_duckdb_rows": pruned_rows,
        "remaining_mb": round(total_size / (1024 * 1024), 2),
        "max_mb": settings.max_capture_storage_mb,
    }
