"""ML model status, run history, and safe one-click retraining endpoints."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import desc, select, update
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.engine.ml_detector import ml_detector
from pydantic import BaseModel
from backend.models import Alert, Flow, MLFeedbackSample, ModelRun
from backend.schemas import RetrainRequest
from ml.train import train_models

router = APIRouter(prefix="/api/ml", tags=["ml"])


class FeedbackIn(BaseModel):
    alert_id: int
    verdict: str  # True Positive | False Positive
    corrected_class: str = "Normal"


@router.post("/feedback")
def submit_feedback(payload: FeedbackIn, db: Session = Depends(get_db)):
    """Queue analyst-triaged alert flow for Active Learning incremental retraining."""
    if payload.verdict not in ("True Positive", "False Positive"):
        raise HTTPException(status_code=400, detail="Verdict must be 'True Positive' or 'False Positive'.")
    alert = db.get(Alert, payload.alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    feats = "{}"
    if alert.flow_id:
        flow = db.get(Flow, alert.flow_id)
        if flow:
            feats = flow.features_json or "{}"
    corrected = alert.alert_type if payload.verdict == "True Positive" else "Normal"
    sample = MLFeedbackSample(
        alert_id=alert.id,
        flow_id=alert.flow_id,
        verdict=payload.verdict,
        corrected_class=payload.corrected_class or corrected,
        features_json=feats,
        used_in_training=False,
    )
    db.add(sample)
    db.commit()
    db.refresh(sample)
    return {"id": sample.id, "alert_id": sample.alert_id, "verdict": sample.verdict, "corrected_class": sample.corrected_class}


@router.get("/feedback")
def list_feedback(db: Session = Depends(get_db)):
    rows = list(db.scalars(select(MLFeedbackSample).order_by(desc(MLFeedbackSample.created_at)).limit(100)).all())
    return {
        "total": len(rows),
        "pending_retrain": sum(1 for r in rows if not r.used_in_training),
        "items": [
            {
                "id": r.id,
                "alert_id": r.alert_id,
                "verdict": r.verdict,
                "corrected_class": r.corrected_class,
                "used_in_training": r.used_in_training,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


def persist_model_run(db: Session, metrics: dict, notes: str | None = None) -> ModelRun:
    db.execute(update(ModelRun).values(is_active=False))
    run = ModelRun(
        trained_at=datetime.fromisoformat(metrics["trained_at"]) if metrics.get("trained_at") else datetime.now(timezone.utc),
        dataset_source=metrics.get("dataset_source", "synthetic_bootstrap"),
        is_synthetic=bool(metrics.get("is_synthetic", True)),
        sample_count=int(metrics.get("sample_count", 0)),
        train_count=int(metrics.get("train_count", 0)),
        test_count=int(metrics.get("test_count", 0)),
        rf_accuracy=float(metrics.get("rf_accuracy", 0.0)),
        rf_precision_macro=float(metrics.get("rf_precision_macro", 0.0)),
        rf_recall_macro=float(metrics.get("rf_recall_macro", 0.0)),
        rf_f1_macro=float(metrics.get("rf_f1_macro", 0.0)),
        per_class_metrics_json=json.dumps(metrics.get("per_class_metrics", {})),
        confusion_matrix_json=json.dumps(metrics.get("confusion_matrix", {})),
        feature_importances_json=json.dumps(metrics.get("feature_importances", [])),
        if_contamination=float(metrics.get("if_contamination", 0.08)),
        is_active=True,
        notes=notes,
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


@router.get("/status")
def ml_status(db: Session = Depends(get_db)):
    ml_detector.ensure_loaded(auto_train=True)
    status = ml_detector.status()
    runs = list(db.scalars(select(ModelRun).order_by(desc(ModelRun.trained_at)).limit(10)).all())
    return {
        **status,
        "runs": [
            {
                "id": r.id,
                "trained_at": r.trained_at.isoformat(),
                "dataset_source": r.dataset_source,
                "is_synthetic": r.is_synthetic,
                "sample_count": r.sample_count,
                "rf_accuracy": r.rf_accuracy,
                "rf_precision_macro": r.rf_precision_macro,
                "rf_recall_macro": r.rf_recall_macro,
                "rf_f1_macro": r.rf_f1_macro,
                "if_contamination": r.if_contamination,
                "is_active": r.is_active,
            }
            for r in runs
        ],
    }


@router.post("/retrain")
def retrain_synthetic(payload: RetrainRequest | None = None, db: Session = Depends(get_db)):
    req = payload or RetrainRequest()
    try:
        metrics = train_models(
            artifacts_dir=settings.artifacts_path,
            samples_per_class=req.samples_per_class,
            if_contamination=req.if_contamination,
        )
        ml_detector.reload()
        run = persist_model_run(db, metrics, notes="Retrained via dashboard synthetic bootstrap action.")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Model retraining failed: {exc}") from exc
    return {"status": "retrained", "run_id": run.id, "metrics": metrics}


@router.post("/retrain-csv")
async def retrain_from_csv(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Upload a valid .csv dataset file.")
    max_bytes = settings.max_upload_mb * 1024 * 1024
    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail=f"CSV exceeds {settings.max_upload_mb} MB limit.")
    temp_path = settings.upload_path / f"dataset_{uuid.uuid4().hex[:8]}.csv"
    temp_path.write_bytes(content)
    try:
        metrics = train_models(artifacts_dir=settings.artifacts_path, csv_path=temp_path)
        ml_detector.reload()
        run = persist_model_run(db, metrics, notes=f"Retrained from uploaded CSV: {file.filename}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"CSV training failed: {exc}") from exc
    finally:
        if temp_path.exists():
            temp_path.unlink(missing_ok=True)
    return {"status": "retrained", "run_id": run.id, "metrics": metrics}
