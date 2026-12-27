"""Integration tests for NetSentinel FastAPI endpoints."""

from __future__ import annotations

from pathlib import Path


def test_health_and_core_endpoints(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["database"]["connected"] is True
    assert data["ml_model"]["loaded"] is True

    ifaces = client.get("/api/capture/interfaces")
    assert ifaces.status_code == 200

    ml = client.get("/api/ml/status")
    assert ml.status_code == 200
    assert ml.json()["loaded"] is True
    assert ml.json()["feature_count"] == 32


def test_pcap_upload_triage_and_ip_tagging(client):
    pcap_path = Path("data/samples/port_scan.pcap")
    with pcap_path.open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": ("port_scan.pcap", fh, "application/octet-stream")})
    assert up.status_code == 200
    up_data = up.json()
    sid = up_data["session_id"]
    assert up_data["packet_count"] > 100
    assert up_data["alert_count"] >= 1

    # Summary & protocols reflect real uploaded data
    summary = client.get(f"/api/dashboard/summary?session_id={sid}")
    assert summary.status_code == 200
    assert summary.json()["kpis"]["total_packets"] == up_data["packet_count"]

    protos = client.get(f"/api/protocols?session_id={sid}")
    assert protos.status_code == 200
    assert protos.json()["total_packets"] == up_data["packet_count"]

    # Alert triage PATCH
    alerts = client.get(f"/api/alerts?session_id={sid}").json()["items"]
    assert len(alerts) >= 1
    aid = alerts[0]["id"]
    patched = client.patch(
        f"/api/alerts/{aid}",
        json={"status": "Investigating", "analyst_notes": "Confirmed lab vertical scan."},
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "Investigating"
    assert "lab vertical scan" in patched.json()["analyst_notes"]

    # Suspicious IP PATCH
    ips = client.get("/api/ips").json()["items"]
    assert len(ips) >= 1
    target_ip = ips[0]["ip"]
    ip_patched = client.patch(f"/api/ips/{target_ip}", json={"tag": "watchlist", "analyst_notes": "Lab scanner"})
    assert ip_patched.status_code == 200
    assert ip_patched.json()["tag"] == "watchlist"


def test_upload_rejects_invalid_extension(client):
    bad = client.post("/api/pcap/upload", files={"file": ("notes.txt", b"hello", "text/plain")})
    assert bad.status_code == 400
