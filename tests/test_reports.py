"""Tests verifying CSV, JSON, and PDF report exports are valid and non-empty."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path


def test_export_csv_json_pdf(client):
    pcap_path = Path("data/samples/mixed_attack_lab.pcap")
    with pcap_path.open("rb") as fh:
        up = client.post("/api/pcap/upload", files={"file": ("mixed_attack_lab.pcap", fh, "application/octet-stream")})
    assert up.status_code == 200
    sid = up.json()["session_id"]

    # CSV
    r_csv = client.post(f"/api/reports/export?format=csv&session_id={sid}")
    assert r_csv.status_code == 200
    rows = list(csv.reader(io.StringIO(r_csv.text)))
    assert len(rows) >= 2
    assert "explanation" in rows[0]

    # JSON
    r_json = client.post(f"/api/reports/export?format=json&session_id={sid}")
    assert r_json.status_code == 200
    bundle = json.loads(r_json.content.decode("utf-8"))
    assert bundle["executive_summary"]["total_alerts"] >= 4
    assert bundle["ml_metrics"]["is_synthetic"] is True
    assert len(bundle["recommended_mitigations"]) >= 1

    # PDF (ReportLab)
    r_pdf = client.post(f"/api/reports/export?format=pdf&session_id={sid}")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")
    assert len(r_pdf.content) > 2000

    # Export logs history populated
    hist = client.get("/api/reports/history")
    assert hist.status_code == 200
    assert len(hist.json()["items"]) == 3
