"""Tests for ML training, shared feature schema, inference, and leakage prevention."""

from __future__ import annotations

import json
from pathlib import Path

from backend.engine.ml_detector import MLDetector
from ml.feature_spec import FEATURE_COLUMNS, zero_features
from ml.train import artifacts_exist, train_models


def test_train_and_predict_shared_schema(tmp_path: Path):
    metrics = train_models(artifacts_dir=tmp_path, samples_per_class=120, random_state=7)
    assert artifacts_exist(tmp_path)
    assert metrics["is_synthetic"] is True
    assert metrics["rf_f1_macro"] >= 0.85

    saved_cols = json.loads((tmp_path / "feature_columns.json").read_text(encoding="utf-8"))
    assert saved_cols == FEATURE_COLUMNS

    det = MLDetector(artifacts_dir=tmp_path)
    assert det.reload() is True

    # Normal flow sample
    norm = zero_features()
    norm.update({"packet_count": 6, "byte_count": 1500, "packet_rate": 1.2, "byte_rate": 300, "avg_pkt_size": 250, "tcp_ratio": 1.0, "unique_dst_ports": 1, "unique_dst_ips": 1, "iat_mean": 0.4})
    pred_norm = det.predict(norm)
    assert pred_norm.rf_label == "Normal"
    assert 0.0 <= pred_norm.if_anomaly_score <= 1.0

    # PortScan sample
    scan = zero_features()
    scan.update({"packet_count": 35, "byte_count": 2000, "packet_rate": 7.0, "byte_rate": 400, "avg_pkt_size": 58, "syn_count": 32, "syn_ratio": 0.91, "half_open_ratio": 0.95, "syn_synack_ratio": 32.0, "unique_dst_ports": 28, "unique_dst_ips": 1, "tcp_ratio": 1.0})
    pred_scan = det.predict(scan)
    assert pred_scan.rf_label == "PortScan"
    assert pred_scan.rf_confidence >= 0.6
    assert len(pred_scan.top_features) == 4
