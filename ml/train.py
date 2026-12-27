#!/usr/bin/env python3
"""Train and evaluate NetSentinel Random Forest + Isolation Forest models."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.preprocessing import StandardScaler

from ml.dataset_loader import generate_synthetic_dataset, load_external_csv
from ml.feature_spec import CLASS_LABELS, FEATURE_COLUMNS

DEFAULT_ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"


def train_models(
    artifacts_dir: Path | str = DEFAULT_ARTIFACTS_DIR,
    csv_path: str | Path | None = None,
    samples_per_class: int = 500,
    if_contamination: float = 0.08,
    random_state: int = 42,
) -> dict[str, Any]:
    """Train RandomForestClassifier + IsolationForest with strict train/test separation."""
    out_dir = Path(artifacts_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if csv_path:
        X, y, dataset_source = load_external_csv(csv_path)
        is_synthetic = False
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, stratify=y if y.value_counts().min() >= 2 else None, random_state=random_state
        )
    else:
        X, y, groups = generate_synthetic_dataset(samples_per_class=samples_per_class, seed=random_state)
        dataset_source = "synthetic_bootstrap"
        is_synthetic = True
        splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=random_state)
        train_idx, test_idx = next(splitter.split(X, y, groups=groups))
        X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
        y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

    # Fit scaler STRICTLY on training data to avoid leakage
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train[FEATURE_COLUMNS].to_numpy(dtype=np.float64))
    X_test_scaled = scaler.transform(X_test[FEATURE_COLUMNS].to_numpy(dtype=np.float64))

    # Supervised multi-class Random Forest
    rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=16,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    rf.fit(X_train_scaled, y_train.to_numpy())

    y_pred = rf.predict(X_test_scaled)
    present_labels = [lbl for lbl in CLASS_LABELS if lbl in set(y_train) | set(y_test)]

    acc = float(accuracy_score(y_test, y_pred))
    prec_macro, rec_macro, f1_macro, _ = precision_recall_fscore_support(
        y_test, y_pred, labels=present_labels, average="macro", zero_division=0
    )
    per_prec, per_rec, per_f1, per_sup = precision_recall_fscore_support(
        y_test, y_pred, labels=present_labels, average=None, zero_division=0
    )

    per_class: dict[str, dict[str, float | int]] = {}
    for idx, lbl in enumerate(present_labels):
        per_class[lbl] = {
            "precision": round(float(per_prec[idx]), 4),
            "recall": round(float(per_rec[idx]), 4),
            "f1": round(float(per_f1[idx]), 4),
            "support": int(per_sup[idx]),
        }

    cm = confusion_matrix(y_test, y_pred, labels=present_labels).tolist()

    importances_raw = rf.feature_importances_
    importances = sorted(
        [
            {"feature": col, "importance": round(float(imp), 5)}
            for col, imp in zip(FEATURE_COLUMNS, importances_raw)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )

    # Unsupervised Isolation Forest trained on Normal traffic baseline (falls back to all train if no Normal rows)
    normal_mask = (y_train == "Normal").to_numpy()
    X_if_train = X_train_scaled[normal_mask] if normal_mask.sum() >= 30 else X_train_scaled
    iso = IsolationForest(
        n_estimators=150,
        contamination=float(if_contamination),
        random_state=random_state,
        n_jobs=-1,
    )
    iso.fit(X_if_train)

    # Compute calibration bounds from decision_function on normal vs test for stable [0,1] scoring
    norm_scores = iso.decision_function(X_if_train)
    test_scores = iso.decision_function(X_test_scaled)
    score_low = float(np.percentile(np.concatenate([norm_scores, test_scores]), 2))
    score_high = float(np.percentile(norm_scores, 95))
    if score_high <= score_low:
        score_high = score_low + 0.1

    trained_at = datetime.now(timezone.utc).isoformat()
    metrics: dict[str, Any] = {
        "trained_at": trained_at,
        "dataset_source": dataset_source,
        "is_synthetic": is_synthetic,
        "warning": (
            "Model trained on synthetic bootstrap data. Metrics demonstrate pipeline correctness "
            "and must NOT be interpreted as real-world benchmark performance."
            if is_synthetic
            else "Model trained on imported external dataset."
        ),
        "sample_count": int(len(X)),
        "train_count": int(len(X_train)),
        "test_count": int(len(X_test)),
        "labels": present_labels,
        "rf_accuracy": round(acc, 4),
        "rf_precision_macro": round(float(prec_macro), 4),
        "rf_recall_macro": round(float(rec_macro), 4),
        "rf_f1_macro": round(float(f1_macro), 4),
        "per_class_metrics": per_class,
        "confusion_matrix": {"labels": present_labels, "matrix": cm},
        "feature_importances": importances[:15],
        "if_contamination": float(if_contamination),
        "if_score_calibration": {"low": round(score_low, 5), "high": round(score_high, 5)},
    }

    joblib.dump(rf, out_dir / "model_rf.joblib")
    joblib.dump(iso, out_dir / "model_if.joblib")
    joblib.dump(scaler, out_dir / "scaler.joblib")
    (out_dir / "feature_columns.json").write_text(json.dumps(FEATURE_COLUMNS, indent=2), encoding="utf-8")

    # Export ONNX Runtime graphs via skl2onnx for ultra-low-latency batched scoring
    onnx_exported: dict[str, bool] = {"rf": False, "if": False}
    try:
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType
        from sklearn.pipeline import Pipeline

        initial_type = [("float_input", FloatTensorType([None, len(FEATURE_COLUMNS)]))]
        rf_pipe = Pipeline([("scaler", scaler), ("rf", rf)])
        rf_onnx = convert_sklearn(
            rf_pipe,
            initial_types=initial_type,
            options={id(rf): {"zipmap": False}},
            target_opset={"": 17, "ai.onnx.ml": 3},
        )
        (out_dir / "model_rf.onnx").write_bytes(rf_onnx.SerializeToString())
        onnx_exported["rf"] = True
    except Exception as exc:
        metrics["onnx_rf_error"] = str(exc)[:200]

    try:
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType

        initial_type = [("float_input", FloatTensorType([None, len(FEATURE_COLUMNS)]))]
        if_onnx = convert_sklearn(
            iso,
            initial_types=initial_type,
            target_opset={"": 17, "ai.onnx.ml": 3},
        )
        (out_dir / "model_if.onnx").write_bytes(if_onnx.SerializeToString())
        onnx_exported["if"] = True
    except Exception as exc:
        metrics["onnx_if_error"] = str(exc)[:200]

    metrics["onnx_exported"] = onnx_exported
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    return metrics


def artifacts_exist(artifacts_dir: Path | str = DEFAULT_ARTIFACTS_DIR) -> bool:
    out_dir = Path(artifacts_dir)
    required = [
        "model_rf.joblib",
        "model_if.joblib",
        "scaler.joblib",
        "feature_columns.json",
        "metrics.json",
    ]
    return all((out_dir / name).is_file() for name in required)


if __name__ == "__main__":
    result = train_models()
    print(
        f"Trained [{result['dataset_source']}] — "
        f"Accuracy={result['rf_accuracy']:.4f}, Macro-F1={result['rf_f1_macro']:.4f}, "
        f"Train={result['train_count']}, Test={result['test_count']}"
    )
