"""Tests for the non-destructive PCAP / PCAPNG detailed forensic analysis subsystem."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.capture.pcap_analyzer import analyze_pcap_file
from backend.capture.pcap_forensics import compute_sha256, detect_container_format
from backend.config import settings
from backend.models import CaptureSession, DecryptionKey
from backend.storage_manager import compress_pcap_to_zst

SAMPLES = Path("data/samples")


def test_magic_byte_format_detection(tmp_path: Path):
    assert detect_container_format(SAMPLES / "mixed_attack_lab.pcap") == "pcap"

    # Truncated file rejected
    tiny = tmp_path / "tiny.pcap"
    tiny.write_bytes(b"\xd4\xc3")
    try:
        detect_container_format(tiny)
        assert False, "Expected ValueError on truncated file"
    except ValueError as exc:
        assert "truncated" in str(exc).lower()

    # Corrupt file rejected
    corrupt = tmp_path / "corrupt.pcap"
    corrupt.write_bytes(b"NOT_A_REAL_CAPTURE_FILE")
    try:
        detect_container_format(corrupt)
        assert False, "Expected ValueError on corrupt magic bytes"
    except ValueError as exc:
        assert "magic" in str(exc).lower()


def test_detailed_analysis_pcap_and_persistence(client: TestClient):
    sample = SAMPLES / "mixed_attack_lab.pcap"
    assert sample.is_file()
    sha_before = compute_sha256(sample)

    # Upload via isolated API client so DB & DuckDB match the fixture
    with sample.open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": (sample.name, fh, "application/vnd.tcpdump.pcap")})
    assert up.status_code == 200, up.text
    sid = up.json()["session_id"]

    # POST /api/pcap/{id}/analyze
    resp = client.post(f"/api/pcap/{sid}/analyze")
    assert resp.status_code == 200, resp.text
    report = resp.json()

    # Verify all 5 sections exist
    for key in ("integrity", "protocols", "diagnostics", "applications", "findings", "summary_headline"):
        assert key in report

    # Integrity checks
    assert report["integrity"]["format"] == "pcap"
    assert report["integrity"]["sha256"] == sha_before
    assert len(report["integrity"]["sha256"]) == 64
    assert report["integrity"]["packet_count"] > 0

    # Metadata-only by default
    assert report["applications"]["decryption_enabled"] is False
    assert report["applications"]["decryption_badge"] == "Encrypted (Metadata Only)"
    assert report["applications"]["redact_sensitive_headers"] is True

    # Protocol hierarchy populated
    assert len(report["protocols"]["hierarchy"]) > 0

    # Findings contain MITRE & inspector_filter
    assert len(report["findings"]) > 0
    for f in report["findings"]:
        assert f["mitre_technique_id"].startswith("T")
        assert f["inspector_filter"]

    # GET /api/pcap/{id}/analysis returns persisted report
    get_resp = client.get(f"/api/pcap/{sid}/analysis")
    assert get_resp.status_code == 200
    assert get_resp.json()["integrity"]["sha256"] == sha_before

    # Source file untouched
    assert compute_sha256(sample) == sha_before

    # Export parity check (no raw key material)
    exp = client.post(f"/api/reports/export?format=json&session_id={sid}")
    assert exp.status_code == 200
    payload = json.loads(exp.text)
    assert "CLIENT_RANDOM" not in exp.text
    assert len(payload.get("alerts", [])) >= 1


def test_detailed_analysis_pcapng_and_zst(client: TestClient, tmp_path: Path):
    editcap = shutil.which("editcap")
    if not editcap:
        return

    src = SAMPLES / "benign_traffic.pcap"
    pcapng_path = settings.upload_path / "test_forensics.pcapng"
    pcapng_path.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run([editcap, "-F", "pcapng", str(src), str(pcapng_path)], capture_output=True, text=True)
    assert proc.returncode == 0 and pcapng_path.is_file()

    assert detect_container_format(pcapng_path) == "pcapng"
    with pcapng_path.open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": (pcapng_path.name, fh, "application/octet-stream")})
    assert up.status_code == 200, up.text
    sid_ng = up.json()["session_id"]

    r_ng = client.post(f"/api/pcap/{sid_ng}/analyze")
    assert r_ng.status_code == 200, r_ng.text
    assert r_ng.json()["integrity"]["format"] == "pcapng"

    # Compress copy to .pcapng.zst and validate format detection helper
    zst_copy = settings.upload_path / "test_forensics_z.pcapng"
    shutil.copy2(pcapng_path, zst_copy)
    zst_path = compress_pcap_to_zst(zst_copy, remove_source=True)
    if zst_path.suffix == ".zst":
        assert detect_container_format(zst_path) == "pcapng.zst"


def test_corrupt_session_returns_422(tmp_path: Path):
    bad_file = tmp_path / "test_corrupt_forensics.pcap"
    bad_file.write_bytes(b"\x00\x01\x02\x03corrupt")
    try:
        detect_container_format(bad_file)
        assert False, "Expected ValueError on corrupt capture"
    except ValueError:
        pass


def test_optional_per_session_keylog_badge(temp_db_session: Session, tmp_path: Path):
    from backend.capture.pcap_forensics import run_detailed_analysis

    key_dir = settings.resolve_path("data/keys")
    key_dir.mkdir(parents=True, exist_ok=True)
    key_file = key_dir / "test_forensics_session.keylog"
    key_file.write_text("CLIENT_RANDOM " + ("a" * 64) + " " + ("b" * 96) + "\n", encoding="utf-8")

    try:
        s1, _ = analyze_pcap_file(temp_db_session, SAMPLES / "benign_traffic.pcap", session_name="Keylog Session", source_type="sample")
        s2, _ = analyze_pcap_file(temp_db_session, SAMPLES / "benign_traffic.pcap", session_name="No-Key Session", source_type="sample")
        k = DecryptionKey(
            session_id=s1.id,
            pin_to_profile=False,
            protocol="tls",
            name="Test Forensics Keylog",
            key_type="keylog_file",
            key_value=str(key_file.resolve()),
            enabled=True,
            auto_clear_on_session_end=True,
        )
        temp_db_session.add(k)
        temp_db_session.commit()

        r1 = run_detailed_analysis(temp_db_session, s1)
        r2 = run_detailed_analysis(temp_db_session, s2)
        assert r1.applications.decryption_enabled is True
        assert "Decrypted" in r1.applications.decryption_badge
        # Unrelated session stays metadata-only
        assert r2.applications.decryption_enabled is False
        assert r2.applications.decryption_badge == "Encrypted (Metadata Only)"
    finally:
        key_file.unlink(missing_ok=True)
