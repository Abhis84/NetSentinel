"""Safe .pcap / .pcapng validation and parsing helpers."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scapy.utils import PcapReader

from backend.capture.packet_parser import NormalizedPacket, parse_scapy_packet
from backend.config import settings
from backend.engine.pipeline import DetectionPipeline
from backend.models import CaptureSession
from sqlalchemy.orm import Session

ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}


def validate_pcap_filename(filename: str) -> str:
    safe_name = Path(filename).name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}.")
    return safe_name


def save_uploaded_pcap(filename: str, data: bytes) -> tuple[str, Path]:
    """Validate extension and size limit, then persist safely under upload_dir."""
    original_name = validate_pcap_filename(filename)
    max_bytes = settings.max_upload_mb * 1024 * 1024
    if not data:
        raise ValueError("Uploaded file is empty.")
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size of {settings.max_upload_mb} MB.")
    ext = Path(original_name).suffix.lower()
    # Keep a readable prefix sanitized + short UUID to prevent collisions/traversal
    stem = "".join(c for c in Path(original_name).stem if c.isalnum() or c in ("-", "_"))[:40] or "capture"
    stored_name = f"{stem}_{uuid.uuid4().hex[:8]}{ext}"
    dest = (settings.upload_path / stored_name).resolve()
    if dest.parent != settings.upload_path.resolve():
        raise ValueError("Invalid destination path.")
    dest.write_bytes(data)
    return stored_name, dest


def read_pcap_packets(file_path: Path, max_packets: int | None = None) -> list[NormalizedPacket]:
    """Stream-read a PCAP/PCAPNG file with Scapy PcapReader and normalize records."""
    limit = max_packets or settings.max_packets_per_session
    packets: list[NormalizedPacket] = []
    with PcapReader(str(file_path)) as reader:
        for raw_pkt in reader:
            if len(packets) >= limit:
                break
            norm = parse_scapy_packet(raw_pkt)
            if norm is not None:
                packets.append(norm)
    packets.sort(key=lambda p: p.timestamp)
    return packets


def list_pcap_files() -> list[dict[str, Any]]:
    """List available local sample and uploaded PCAP files."""
    items: list[dict[str, Any]] = []
    for source, directory in (("sample", settings.sample_path), ("upload", settings.upload_path)):
        if not directory.exists():
            continue
        for p in sorted(directory.iterdir()):
            if p.is_file() and p.suffix.lower() in ALLOWED_EXTENSIONS:
                stat = p.stat()
                items.append({
                    "name": p.name,
                    "source": source,
                    "size_bytes": stat.st_size,
                    "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                })
    return items


def resolve_pcap_path(file_name: str, source: str) -> Path:
    """Safely resolve a sample or uploaded PCAP path without path traversal."""
    clean = Path(file_name).name
    base_dir = settings.sample_path.resolve() if source == "sample" else settings.upload_path.resolve()
    candidate = (base_dir / clean).resolve()
    if candidate.parent != base_dir or not candidate.is_file():
        raise FileNotFoundError(f"PCAP file '{clean}' not found in {source} directory.")
    return candidate


def analyze_pcap_file(
    db: Session,
    file_path: Path,
    session_name: str,
    source_type: str = "upload",
) -> tuple[CaptureSession, dict[str, int]]:
    """Parse a PCAP file synchronously, run full detection pipeline, and finalize the session."""
    cap_session = CaptureSession(
        name=session_name[:200],
        source_type=source_type,
        interface_or_file=file_path.name,
        pcap_path=str(file_path.resolve()),
        status="running",
        started_at=datetime.now(timezone.utc),
    )
    db.add(cap_session)
    db.commit()
    db.refresh(cap_session)

    try:
        packets = read_pcap_packets(file_path)
        pipeline = DetectionPipeline()
        stats = pipeline.process_packets_batch(db, cap_session, packets)
        cap_session.status = "completed"
        cap_session.ended_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(cap_session)
        return cap_session, stats
    except Exception as exc:
        cap_session.status = "error"
        cap_session.error_message = str(exc)[:500]
        cap_session.ended_at = datetime.now(timezone.utc)
        db.commit()
        raise
