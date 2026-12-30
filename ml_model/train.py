"""Train SentinelAI Random Forest + Isolation Forest models and persist bundle."""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from ml_model.features import ATTACK_CLASSES, FEATURE_LABELS, FEATURE_NAMES
from ml_model.generate_data import DATA_DIR, DEFAULT_DATASET_PATH, generate_dataset
from ml_model.preprocessing import load_and_clean_csv, prepare_splits

MODEL_DIR = Path(__file__).resolve().parent
IS_VERCEL = bool(os.getenv("VERCEL"))
RUNTIME_MODEL_DIR = Path("/tmp/sentinelai_ml") if IS_VERCEL else MODEL_DIR
MODEL_PATH = RUNTIME_MODEL_DIR / "model.pkl"
METRICS_PATH = RUNTIME_MODEL_DIR / "model_metrics.json"
RUNTIME_DATASET_PATH = (RUNTIME_MODEL_DIR / "network_traffic.csv") if IS_VERCEL else DEFAULT_DATASET_PATH


def _resolve_dataset(data_path: str | None) -> Path:
    if data_path:
        return Path(data_path)
    # Auto-detect any user-dropped real CIC-IDS2017 CSVs first.
    if DATA_DIR.exists():
        for csv_file in sorted(DATA_DIR.glob("*.csv")):
            if csv_file.name != DEFAULT_DATASET_PATH.name:
                return csv_file
    if not IS_VERCEL and DEFAULT_DATASET_PATH.exists():
        return DEFAULT_DATASET_PATH
    if not RUNTIME_DATASET_PATH.exists():
        generate_dataset(RUNTIME_DATASET_PATH)
    return RUNTIME_DATASET_PATH


def train_models(data_path: str | None = None) -> dict:
    dataset_path = _resolve_dataset(data_path)
    df, dataset_type = load_and_clean_csv(dataset_path)

    (
        X_train,
        X_test,
        X_train_scaled,
        X_test_scaled,
        y_train,
        y_test,
        scaler,
        baseline_stats,
    ) = prepare_splits(df)

    # 1. Supervised multi-class Random Forest Classifier.
    n_jobs = 1 if IS_VERCEL else -1
    rf_model = RandomForestClassifier(
        n_estimators=160 if IS_VERCEL else 220,
        max_depth=16,
        min_samples_split=4,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=n_jobs,
    )
    rf_model.fit(X_train_scaled, y_train)
    y_pred = rf_model.predict(X_test_scaled)

    present_classes = [c for c in ATTACK_CLASSES if c in set(y_train.unique()) | set(y_test.unique())]
    report = classification_report(y_test, y_pred, labels=present_classes, output_dict=True, zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=present_classes)

    # 2. Unsupervised Isolation Forest fitted on BENIGN baseline traffic.
    benign_mask_train = (y_train == "BENIGN").to_numpy()
    iso_model = IsolationForest(
        n_estimators=140 if IS_VERCEL else 200,
        contamination=0.05,
        random_state=42,
        n_jobs=n_jobs,
    )
    iso_model.fit(X_train_scaled[benign_mask_train])

    # Calibrate raw decision_function scores using benign training quantiles.
    benign_scores = iso_model.decision_function(X_train_scaled[benign_mask_train])
    test_scores = iso_model.decision_function(X_test_scaled)
    is_malicious_test = (y_test != "BENIGN").astype(int).to_numpy()
    iso_preds = (iso_model.predict(X_test_scaled) == -1).astype(int)

    # Higher inverted score = more anomalous.
    iso_roc_auc = float(roc_auc_score(is_malicious_test, -test_scores))
    iso_recall = float(recall_score(is_malicious_test, iso_preds, zero_division=0))
    iso_precision = float(precision_score(is_malicious_test, iso_preds, zero_division=0))
    iso_f1 = float(f1_score(is_malicious_test, iso_preds, zero_division=0))
    iso_false_positive_rate = float(
        np.mean(iso_preds[is_malicious_test == 0]) if np.any(is_malicious_test == 0) else 0.0
    )

    feature_importances = sorted(
        [
            {
                "feature": name,
                "label": FEATURE_LABELS.get(name, name),
                "importance": round(float(imp), 4),
            }
            for name, imp in zip(FEATURE_NAMES, rf_model.feature_importances_)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )

    class_distribution = {str(k): int(v) for k, v in df["Label"].value_counts().items()}

    metrics = {
        "model_version": "sentinel-ml-1.0.0",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_name": dataset_path.name,
        "dataset_type": dataset_type,
        "total_samples": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "classes": present_classes,
        "class_distribution": class_distribution,
        "random_forest": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision_weighted": round(float(precision_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
            "recall_weighted": round(float(recall_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
            "f1_weighted": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
            "per_class": {
                cls: {
                    "precision": round(float(report[cls]["precision"]), 4),
                    "recall": round(float(report[cls]["recall"]), 4),
                    "f1": round(float(report[cls]["f1-score"]), 4),
                    "support": int(report[cls]["support"]),
                }
                for cls in present_classes
            },
            "confusion_matrix": cm.tolist(),
            "feature_importances": feature_importances,
        },
        "isolation_forest": {
            "roc_auc": round(iso_roc_auc, 4),
            "anomaly_detection_rate": round(iso_recall, 4),
            "precision": round(iso_precision, 4),
            "f1": round(iso_f1, 4),
            "false_positive_rate": round(iso_false_positive_rate, 4),
            "benign_score_p05": round(float(np.quantile(benign_scores, 0.05)), 5),
            "benign_score_median": round(float(np.median(benign_scores)), 5),
        },
    }

    bundle = {
        "rf_model": rf_model,
        "iso_model": iso_model,
        "scaler": scaler,
        "feature_names": FEATURE_NAMES,
        "classes": list(rf_model.classes_),
        "baseline_stats": baseline_stats,
        "iso_calibration": {
            "min_score": float(np.quantile(test_scores, 0.01)),
            "benign_p05": float(np.quantile(benign_scores, 0.05)),
            "benign_median": float(np.median(benign_scores)),
            "max_score": float(np.quantile(benign_scores, 0.99)),
        },
        "metrics": metrics,
    }

    RUNTIME_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train SentinelAI ML models.")
    parser.add_argument("--data-path", type=str, default=None, help="Optional path to a CIC-IDS2017 CSV file.")
    args = parser.parse_args()
    result = train_models(args.data_path)
    print(f"Trained {result['model_version']} on {result['total_samples']} rows ({result['dataset_type']})")
    print(f"Random Forest Accuracy: {result['random_forest']['accuracy']:.4f} | F1: {result['random_forest']['f1_weighted']:.4f}")
    print(f"Isolation Forest ROC-AUC: {result['isolation_forest']['roc_auc']:.4f} | Detection Rate: {result['isolation_forest']['anomaly_detection_rate']:.4f}")
    print(f"Saved model bundle to {MODEL_PATH}")
