"""Verification tests for default metadata-only, optional per-session TLS decryption, redaction, and export exclusion."""

from __future__ import annotations

from pathlib import Path

from backend.capture.wireshark_suite import redact_sensitive_headers
from backend.schemas import DecryptionConfig


def test_decryption_config_defaults_metadata_only():
    cfg = DecryptionConfig()
    assert cfg.enabled is False
    assert cfg.keylog_path is None
    assert cfg.redact_sensitive_headers is True
    assert cfg.auto_clear_on_session_end is True


def test_header_redaction_masks_secrets():
    sample = (
        "GET /private HTTP/1.1\r\n"
        "Host: lab.local\r\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\r\n"
        "Cookie: sessionid=abc123def; theme=dark\r\n"
        "Set-Cookie: sid=xyz999; HttpOnly\r\n"
    )
    masked = redact_sensitive_headers(sample, enabled=True)
    assert "eyJhbGciOiJIUzI1NiJ9" not in masked
    assert "abc123def" not in masked
    assert "xyz999" not in masked
    assert "[MASKED]" in masked
    assert redact_sensitive_headers(sample, enabled=False) == sample


def test_per_session_decryption_isolation_and_export_exclusion(client):
    pcap_path = Path("data/samples/mixed_attack_lab.pcap")
    with pcap_path.open("rb") as fh:
        s1 = client.post("/api/pcap/upload", files={"file": ("s1.pcap", fh, "application/octet-stream")}).json()["session_id"]
    with pcap_path.open("rb") as fh:
        s2 = client.post("/api/pcap/upload", files={"file": ("s2.pcap", fh, "application/octet-stream")}).json()["session_id"]

    # Default state: BOTH sessions are Encrypted (Metadata Only)
    st1_default = client.get(f"/api/suite/keys/session/{s1}/status").json()
    assert st1_default["badge"] == "Encrypted (Metadata Only)"
    assert st1_default["decryption"]["enabled"] is False
    ws_status = client.get(f"/api/wireshark/status/{s1}").json()
    assert ws_status["decryption_badge"] == "Encrypted (Metadata Only)"

    # Upload keylog strictly bound to session s1
    key_material = b"CLIENT_RANDOM deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567 secret_key_material_999\n"
    up = client.post(
        "/api/suite/keys",
        data={"protocol": "tls", "name": "s1_key", "key_type": "keylog_file", "session_id": str(s1)},
        files={"file": ("s1_sslkey.log", key_material, "text/plain")},
    )
    assert up.status_code == 200
    assert "secret_key_material_999" not in up.text

    # s1 is now Decrypted; s2 REMAINS Encrypted (Metadata Only) — no cross-session bleed!
    assert client.get(f"/api/suite/keys/session/{s1}/status").json()["badge"] == "Decrypted (Key Attached)"
    assert client.get(f"/api/suite/keys/session/{s2}/status").json()["badge"] == "Encrypted (Metadata Only)"

    # Reports (CSV, JSON, PDF) MUST NOT contain raw key material
    for fmt in ("csv", "json", "pdf"):
        rep = client.post(f"/api/reports/export?format={fmt}&session_id={s1}")
        assert rep.status_code == 200
        assert b"secret_key_material_999" not in rep.content
        assert b"CLIENT_RANDOM" not in rep.content

    # Clear s1 keys -> returns to Encrypted (Metadata Only) and deletes key file on disk
    stored_path = Path("data/keys") / up.json()["stored_path"]
    assert stored_path.is_file()
    cleared = client.post(f"/api/suite/keys/session/{s1}/clear").json()
    assert cleared["removed_keys"] == 1
    assert cleared["badge"] == "Encrypted (Metadata Only)"
    assert not stored_path.exists()
