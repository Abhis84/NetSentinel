"""Accelerated ML inference wrapper supporting batched ONNX Runtime + joblib fallback."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from backend.config import settings
from ml.feature_spec import FEATURE_COLUMNS, vectorize_features
from ml.train import artifacts_exist, train_models


@dataclass(slots=True)
class MLPrediction:
    rf_label: str
    rf_confidence: float
    rf_probabilities: dict[str, float]
    if_anomaly_score: float
    top_features: list[dict[str, Any]]


class MLDetector:
    """Thread-safe inference engine using ONNX Runtime for batched scoring (fallback: scikit-learn)."""

    def __init__(self, artifacts_dir: Path | None = None) -> None:
        self.artifacts_dir = artifacts_dir or settings.artifacts_path
        self._lock = threading.RLock()
        self.rf_model = None
        self.if_model = None
        self.scaler = None
        self.rf_onnx = None
        self.if_onnx = None
        self.rf_classes: list[str] = []
        self.backend: str = "sklearn"
        self.feature_columns: list[str] = list(FEATURE_COLUMNS)
        self.metrics: dict[str, Any] = {}
        self.score_low: float = -0.25
        self.score_high: float = 0.15

    def ensure_loaded(self, auto_train: bool = True) -> bool:
        with self._lock:
            if self.rf_model is not None and self.if_model is not None and self.scaler is not None:
                return True
            if not artifacts_exist(self.artifacts_dir):
                if not auto_train:
                    return False
                train_models(artifacts_dir=self.artifacts_dir)
            return self.reload()

    def reload(self) -> bool:
        with self._lock:
            if not artifacts_exist(self.artifacts_dir):
                return False
            self.rf_model = joblib.load(self.artifacts_dir / "model_rf.joblib")
            self.if_model = joblib.load(self.artifacts_dir / "model_if.joblib")
            if hasattr(self.rf_model, "n_jobs"):
                self.rf_model.n_jobs = 1
            if hasattr(self.if_model, "n_jobs"):
                self.if_model.n_jobs = 1
            self.scaler = joblib.load(self.artifacts_dir / "scaler.joblib")
            self.rf_classes = [str(c) for c in getattr(self.rf_model, "classes_", [])]
            self.feature_columns = json.loads(
                (self.artifacts_dir / "feature_columns.json").read_text(encoding="utf-8")
            )
            self.metrics = json.loads(
                (self.artifacts_dir / "metrics.json").read_text(encoding="utf-8")
            )
            cal = self.metrics.get("if_score_calibration", {})
            self.score_low = float(cal.get("low", -0.25))
            self.score_high = float(cal.get("high", 0.15))
            if self.score_high <= self.score_low:
                self.score_high = self.score_low + 0.1

            # Load ONNX Runtime sessions if exported
            self.rf_onnx = None
            self.if_onnx = None
            self.backend = "sklearn"
            try:
                import onnxruntime as ort

                sess_opts = ort.SessionOptions()
                sess_opts.intra_op_num_threads = 2
                rf_path = self.artifacts_dir / "model_rf.onnx"
                if rf_path.is_file():
                    self.rf_onnx = ort.InferenceSession(str(rf_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
                    self.backend = "onnxruntime"
                if_path = self.artifacts_dir / "model_if.onnx"
                if if_path.is_file():
                    self.if_onnx = ort.InferenceSession(str(if_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
            except Exception:
                self.rf_onnx = None
                self.if_onnx = None
                self.backend = "sklearn"
            return True

    def predict_batch(self, feature_dicts: list[dict[str, float]]) -> list[MLPrediction]:
        """Score a batch of 1–500 flows simultaneously (uses ONNX Runtime when available)."""
        if not feature_dicts:
            return []
        with self._lock:
            if self.rf_model is None or self.scaler is None or self.if_model is None:
                self.ensure_loaded(auto_train=True)

            mat_raw = np.array([vectorize_features(fd, self.feature_columns) for fd in feature_dicts], dtype=np.float32)
            mat_scaled = self.scaler.transform(mat_raw.astype(np.float64)).astype(np.float32)

            if self.rf_onnx is not None:
                inp_name = self.rf_onnx.get_inputs()[0].name
                outputs = self.rf_onnx.run(None, {inp_name: mat_raw})
                probs_mat = np.asarray(outputs[1], dtype=np.float64)
            else:
                probs_mat = np.asarray(self.rf_model.predict_proba(mat_scaled), dtype=np.float64)

            if self.if_onnx is not None:
                if_inp = self.if_onnx.get_inputs()[0].name
                if_out = self.if_onnx.run(None, {if_inp: mat_scaled})
                raw_if_scores = np.asarray(if_out[1], dtype=np.float64).reshape(-1)
            else:
                raw_if_scores = np.asarray(self.if_model.decision_function(mat_scaled), dtype=np.float64)

            norm_if_scores = np.clip((self.score_high - raw_if_scores) / (self.score_high - self.score_low), 0.0, 1.0)
            importances = getattr(self.rf_model, "feature_importances_", np.ones(len(self.feature_columns)))

            results: list[MLPrediction] = []
            for row_i, fd in enumerate(feature_dicts):
                probs = probs_mat[row_i]
                best_idx = int(np.argmax(probs))
                rf_label = self.rf_classes[best_idx] if best_idx < len(self.rf_classes) else "Normal"
                rf_conf = float(probs[best_idx])
                prob_map = {cls: round(float(p), 4) for cls, p in zip(self.rf_classes, probs)}

                # Top contributing features via |z| * RF importance
                z_row = np.abs(mat_scaled[row_i])
                scores = z_row * importances
                top_idx = np.argsort(scores)[-4:][::-1]
                top_feats = [
                    {
                        "feature": self.feature_columns[idx],
                        "value": round(float(fd.get(self.feature_columns[idx], 0.0)), 4),
                        "z_score": round(float(z_row[idx]), 2),
                        "contribution": round(float(scores[idx]), 4),
                    }
                    for idx in top_idx
                ]
                results.append(MLPrediction(
                    rf_label=rf_label,
                    rf_confidence=round(rf_conf, 4),
                    rf_probabilities=prob_map,
                    if_anomaly_score=round(float(norm_if_scores[row_i]), 4),
                    top_features=top_feats,
                ))
            return results

    def predict(self, features: dict[str, float]) -> MLPrediction:
        return self.predict_batch([features])[0]

    def status(self) -> dict[str, Any]:
        with self._lock:
            loaded = self.rf_model is not None and self.if_model is not None
            return {
                "loaded": loaded,
                "inference_backend": self.backend,
                "onnx_rf_loaded": self.rf_onnx is not None,
                "onnx_if_loaded": self.if_onnx is not None,
                "artifacts_dir": str(self.artifacts_dir),
                "feature_count": len(self.feature_columns),
                "feature_columns": self.feature_columns,
                "metrics": self.metrics,
            }


ml_detector = MLDetector()
