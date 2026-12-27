"""Milestone 3 tests: JA4/JA4S, C2 beaconing, lateral/brute/ARP/exfil rules, MITRE, dedup, assets, active learning & EVE JSON."""

from __future__ import annotations

import json
from pathlib import Path

from backend.engine.ndr_detectors import (
    compute_ja4_client,
    compute_ja4s_server,
    detect_arp_spoofing,
    detect_c2_beaconing,
    detect_exfiltration_ratio,
    detect_lateral_and_brute,
    get_mitre_mapping,
)


def test_ja4_and_ja4s_fingerprinting():
    ja4 = compute_ja4_client("t", "1.3", True, [0x1301, 0x1302, 0x0A0A], [0, 16, 43, 51, 0x2A2A], "h2")
    assert ja4.startswith("t13d0204h2_")
    assert len(ja4.split("_")) == 3

    ja4s = compute_ja4s_server("t", "1.3", 0x1301, [43, 51], "h2")
    assert ja4s.startswith("t1302h2_1301_")


def test_c2_beaconing_and_ndr_rules():
    # Periodic 5s beacon with tiny jitter
    ts = [100.0 + i * 5.0 + (0.05 if i % 2 else -0.05) for i in range(10)]
    sig = detect_c2_beaconing(ts, "192.168.1.50", "198.51.100.20")
    assert sig is not None and sig.alert_type == "C2Beaconing"

    # Non-periodic burst should not flag beaconing
    noisy = [100.0, 101.2, 109.5, 110.1, 128.0, 129.3, 145.0]
    assert detect_c2_beaconing(noisy, "192.168.1.50", "198.51.100.20") is None

    # Lateral movement & brute force
    lat = detect_lateral_and_brute(
        "10.0.0.5",
        {"10.0.0.10": {445}, "10.0.0.11": {3389}, "10.0.0.12": {5985}},
        {22: 25},
    )
    types = {s.alert_type for s in lat}
    assert "LateralMovement" in types and "BruteForce" in types

    # ARP spoofing
    arp = detect_arp_spoofing({"192.168.1.1": {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"}})
    assert len(arp) == 1 and arp[0].alert_type == "ARPSpoofing"

    # Exfiltration ratio
    exfil = detect_exfiltration_ratio("192.168.1.8", "203.0.113.5", 250_000, 5_000)
    assert exfil is not None and exfil.alert_type == "Exfiltration"

    # MITRE mapping
    assert get_mitre_mapping("DNSAnomaly")["technique_id"] == "T1071.004"
    assert get_mitre_mapping("ARPSpoofing")["technique_id"] == "T1557.002"


def test_assets_active_learning_and_eve_json(client):
    # Asset inventory with OUI lookup
    a = client.post("/api/intel/assets", json={"ip": "192.168.1.42", "mac": "B8:27:EB:11:22:33", "hostname": "pi-sensor", "discovery_source": "ARP"})
    assert a.status_code == 200 and a.json()["vendor"] == "Raspberry Pi" and a.json()["is_new"] is True
    ack = client.post("/api/intel/assets/192.168.1.42/acknowledge")
    assert ack.status_code == 200 and ack.json()["is_new"] is False

    # Upload mixed PCAP -> alerts include MITRE fields & count/first_seen/last_seen
    with Path("data/samples/mixed_attack_lab.pcap").open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": ("mixed_attack_lab.pcap", fh, "application/octet-stream")})
    assert up.status_code == 200
    sid = up.json()["session_id"]

    alerts = client.get(f"/api/alerts?session_id={sid}").json()["items"]
    assert len(alerts) >= 1
    first = alerts[0]
    assert first["mitre_technique_id"].startswith("T")
    assert first["count"] >= 1

    # Active learning feedback loop
    fb = client.post("/api/ml/feedback", json={"alert_id": first["id"], "verdict": "False Positive", "corrected_class": "Normal"})
    assert fb.status_code == 200
    fb_list = client.get("/api/ml/feedback").json()
    assert fb_list["pending_retrain"] >= 1

    # Suricata EVE JSON export
    eve = client.get(f"/api/alerts/export/eve-json?session_id={sid}")
    assert eve.status_code == 200
    lines = [ln for ln in eve.text.splitlines() if ln.strip()]
    assert len(lines) >= 1
    parsed = json.loads(lines[0])
    assert parsed["event_type"] == "alert"
    assert "mitre_technique_id" in parsed["alert"]["metadata"]
