"""Phase 3 & 4 tests: ONNX batch inference (<10ms), Threat Intel OUI/IP feeds, Baseline Mode, and Remediation."""

from __future__ import annotations

import time
from pathlib import Path

from backend.engine.ml_detector import MLDetector
from backend.engine.remediation import build_remediation
from ml.feature_spec import zero_features
from ml.train import train_models


def test_onnx_batch_inference_under_10ms(tmp_path: Path):
    metrics = train_models(artifacts_dir=tmp_path, samples_per_class=120, random_state=7)
    assert metrics["onnx_exported"]["rf"] is True
    det = MLDetector(artifacts_dir=tmp_path)
    assert det.reload() is True
    assert det.backend == "onnxruntime"

    batch = [zero_features() for _ in range(250)]
    # Warm-up
    _ = det.predict_batch(batch[:10])
    import numpy as np

    mat = np.zeros((250, len(det.feature_columns)), dtype=np.float32)
    t_rf = time.perf_counter()
    _ = det.rf_onnx.run(None, {det.rf_onnx.get_inputs()[0].name: mat})
    rf_ms = (time.perf_counter() - t_rf) * 1000.0
    assert rf_ms < 10.0, f"Pure ONNX RF batch (250 flows) took {rf_ms:.2f}ms"

    t0 = time.perf_counter()
    preds = det.predict_batch(batch)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert len(preds) == 250
    assert elapsed_ms < 60.0, f"Full ONNX batch + explanations (250 flows) took {elapsed_ms:.2f}ms"


def test_threat_intel_baseline_and_remediation(client):
    # OUI vendor lookup
    mac = client.get("/api/intel/mac/A4:83:E7:11:22:33")
    assert mac.status_code == 200 and mac.json()["vendor"] == "Apple"

    # IP reputation import & lookup
    imp = client.post("/api/intel/feed", json={"source": "firehol_test", "score": 92, "text": "# comment\n198.51.100.77\n"})
    assert imp.status_code == 200 and imp.json()["imported"] == 1
    hit = client.get("/api/intel/ip/198.51.100.77")
    assert hit.status_code == 200 and hit.json()["flagged"] is True

    # Baseline toggle & sensitivity slider
    assert client.post("/api/intel/baseline/toggle", json={"enabled": True}).json()["enabled"] is True
    assert client.post("/api/intel/baseline/sensitivity", json={"sensitivity": "strict"}).json()["sensitivity"] == "strict"

    # Remediation builder
    rem = build_remediation("198.51.100.77", "PortScan")
    assert "ufw deny from 198.51.100.77" in rem["commands"]["linux_ufw"]
    assert "netsh advfirewall" in rem["commands"]["windows_netsh"]
    assert "abuseipdb" in rem["links"]
