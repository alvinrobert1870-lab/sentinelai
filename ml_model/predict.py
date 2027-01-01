"""Reusable ML prediction & explainability interface for the FastAPI backend."""

from __future__ import annotations

import io
import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from ml_model.features import FEATURE_LABELS, FEATURE_NAMES

MODEL_DIR = Path(__file__).resolve().parent
RUNTIME_MODEL_DIR = Path("/tmp/sentinelai_ml") if os.getenv("VERCEL") else MODEL_DIR
MODEL_PATH = MODEL_DIR / "model.pkl"
RUNTIME_MODEL_PATH = RUNTIME_MODEL_DIR / "model.pkl"
METRICS_PATH = MODEL_DIR / "model_metrics.json"
RUNTIME_METRICS_PATH = RUNTIME_MODEL_DIR / "model_metrics.json"


@lru_cache(maxsize=1)
def load_bundle() -> dict[str, Any]:
    if MODEL_PATH.exists():
        return joblib.load(MODEL_PATH)
    if RUNTIME_MODEL_PATH.exists():
        return joblib.load(RUNTIME_MODEL_PATH)
    from ml_model.train import train_models

    train_models()
    return joblib.load(RUNTIME_MODEL_PATH)


def get_model_metrics() -> dict[str, Any]:
    if METRICS_PATH.exists():
        return json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    if RUNTIME_METRICS_PATH.exists():
        return json.loads(RUNTIME_METRICS_PATH.read_text(encoding="utf-8"))
    return load_bundle()["metrics"]


def validate_and_activate_bundle(raw_bytes: bytes, filename: str) -> dict[str, Any]:
    """Validate an uploaded .pkl model bundle and activate it in runtime."""
    if not filename.lower().endswith(".pkl"):
        raise ValueError("Only .pkl model bundle files are supported.")
    try:
        bundle = joblib.load(io.BytesIO(raw_bytes))
    except Exception as exc:
        raise ValueError(f"Failed to deserialize pickle file: {exc}") from exc

    if not isinstance(bundle, dict):
        raise ValueError("Incompatible .pkl format: expected a dictionary bundle with rf_model, iso_model, and scaler.")

    required_keys = {"rf_model", "iso_model", "scaler"}
    missing = required_keys - set(bundle.keys())
    if missing:
        raise ValueError(f"Incompatible model bundle. Missing required keys: {', '.join(sorted(missing))}")

    if not hasattr(bundle["rf_model"], "predict_proba") or not hasattr(bundle["iso_model"], "decision_function"):
        raise ValueError("Uploaded models must implement predict_proba (RF) and decision_function (Isolation Forest).")

    current = load_bundle()
    bundle.setdefault("baseline_stats", current["baseline_stats"])
    bundle.setdefault("iso_calibration", current["iso_calibration"])
    metrics = bundle.setdefault("metrics", current["metrics"])
    metrics["uploaded_filename"] = filename
    metrics["model_version"] = metrics.get("model_version") or f"custom-{filename}"

    RUNTIME_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, RUNTIME_MODEL_PATH)
    RUNTIME_METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    load_bundle.cache_clear()
    load_bundle()
    return metrics


def _calibrate_anomaly_score(raw_decision: float, calibration: dict[str, float]) -> float:
    """Convert Isolation Forest decision_function (lower=anomalous) to 0–100 score."""
    low = calibration.get("min_score", -0.22)
    high = calibration.get("max_score", 0.18)
    span = max(high - low, 1e-4)
    normalized = (high - raw_decision) / span
    return round(float(np.clip(normalized * 100.0, 2.0, 99.0)), 1)


def _compute_feature_deviations(
    feature_values: dict[str, float],
    baseline_stats: dict[str, dict[str, float]],
    rf_importances: dict[str, float],
) -> tuple[list[dict[str, Any]], list[str]]:
    deviations: list[dict[str, Any]] = []
    for name in FEATURE_NAMES:
        val = float(feature_values[name])
        stats = baseline_stats[name]
        mean = stats["mean"]
        std = max(stats["std"], 1e-4)
        z_score = (val - mean) / std
        importance = rf_importances.get(name, 0.05)
        contribution = abs(z_score) * (0.4 + importance * 6.0)
        direction = "elevated" if z_score > 0.3 else ("lower" if z_score < -0.3 else "normal")
        deviations.append(
            {
                "feature": name,
                "label": FEATURE_LABELS.get(name, name),
                "value": round(val, 2),
                "baseline_mean": round(mean, 2),
                "z_score": round(float(np.clip(z_score, -15.0, 25.0)), 2),
                "direction": direction,
                "contribution": round(float(contribution), 2),
            }
        )

    deviations.sort(key=lambda item: item["contribution"], reverse=True)

    bullets: list[str] = []
    if feature_values["total_bytes_out"] > baseline_stats["total_bytes_out"]["p95"] * 1.8:
        ratio = feature_values["total_bytes_out"] / max(baseline_stats["total_bytes_out"]["mean"], 0.1)
        bullets.append(
            f"Unusual outbound data transfer ({feature_values['total_bytes_out']:.1f} MB, ~{ratio:.1f}x normal baseline)."
        )
    if feature_values["external_ip_flag"] >= 1 and (
        feature_values["total_bytes_out"] > 50 or feature_values["connection_freq"] > 60 or feature_values["failed_logins"] >= 5
    ):
        bullets.append("Communication with an unfamiliar or high-risk external destination IP.")
    if feature_values["connection_freq"] > baseline_stats["connection_freq"]["p95"] * 1.4:
        bullets.append(
            f"Abnormal connection frequency ({feature_values['connection_freq']:.0f} req/min vs {baseline_stats['connection_freq']['mean']:.0f} baseline)."
        )
    if feature_values["unique_dst_ips"] >= 15:
        bullets.append(
            f"Horizontal scanning indicator: contacted {int(feature_values['unique_dst_ips'])} distinct destination IPs."
        )
    if feature_values["failed_logins"] >= 6:
        bullets.append(
            f"Repeated authentication failures ({int(feature_values['failed_logins'])} failed login attempts detected)."
        )
    if feature_values["total_fwd_packets"] > baseline_stats["total_fwd_packets"]["p95"] * 2.5:
        bullets.append(
            f"Spike in outbound packet volume ({int(feature_values['total_fwd_packets'])} packets in flow)."
        )
    if feature_values["off_hours_flag"] >= 1 and (
        feature_values["external_ip_flag"] >= 1 or feature_values["total_bytes_out"] > 40 or feature_values["failed_logins"] >= 5
    ):
        bullets.append("Activity occurred outside standard corporate operating hours.")

    if not bullets and deviations:
        top = deviations[0]
        if abs(top["z_score"]) >= 2.0:
            bullets.append(
                f"{top['label']} deviated significantly from baseline ({top['value']} vs {top['baseline_mean']} mean)."
            )

    return deviations[:6], bullets


def analyze_event(event: dict[str, Any]) -> dict[str, Any]:
    """Run Random Forest + Isolation Forest on a single network flow event."""
    bundle = load_bundle()
    rf_model = bundle["rf_model"]
    iso_model = bundle["iso_model"]
    scaler = bundle["scaler"]
    baseline_stats = bundle["baseline_stats"]
    calibration = bundle["iso_calibration"]

    feature_values: dict[str, float] = {}
    for name in FEATURE_NAMES:
        raw = event.get(name, baseline_stats[name]["mean"])
        try:
            feature_values[name] = float(raw) if raw is not None else float(baseline_stats[name]["mean"])
        except (TypeError, ValueError):
            feature_values[name] = float(baseline_stats[name]["mean"])

    # Fill derived flow rates if caller omitted them.
    duration = max(feature_values["flow_duration"], 0.1)
    if "flow_bytes_per_sec" not in event or event.get("flow_bytes_per_sec") is None:
        feature_values["flow_bytes_per_sec"] = (
            (feature_values["total_bytes_out"] + feature_values["total_bytes_in"]) * 1024.0
        ) / duration
    if "flow_packets_per_sec" not in event or event.get("flow_packets_per_sec") is None:
        feature_values["flow_packets_per_sec"] = (
            feature_values["total_fwd_packets"] + feature_values["total_bwd_packets"]
        ) / duration
    if "avg_packet_size" not in event or event.get("avg_packet_size") is None:
        pkts = max(feature_values["total_fwd_packets"] + feature_values["total_bwd_packets"], 1.0)
        feature_values["avg_packet_size"] = min(
            max(((feature_values["total_bytes_out"] + feature_values["total_bytes_in"]) * 1024.0) / pkts, 40.0),
            1500.0,
        )

    X_df = pd.DataFrame([[feature_values[name] for name in FEATURE_NAMES]], columns=FEATURE_NAMES)
    X_scaled = scaler.transform(X_df)

    # Random Forest prediction.
    probs = rf_model.predict_proba(X_scaled)[0]
    classes = list(rf_model.classes_)
    class_probs = {cls: round(float(p), 4) for cls, p in sorted(zip(classes, probs), key=lambda x: x[1], reverse=True)}
    best_idx = int(np.argmax(probs))
    attack_category = str(classes[best_idx])
    confidence = round(float(probs[best_idx]), 4)
    malicious_probability = round(float(1.0 - class_probs.get("BENIGN", 0.0)), 4)

    # Isolation Forest anomaly detection.
    raw_decision = float(iso_model.decision_function(X_scaled)[0])
    anomaly_score = _calibrate_anomaly_score(raw_decision, calibration)
    is_anomaly = bool(iso_model.predict(X_scaled)[0] == -1 or anomaly_score >= 62.0)

    if attack_category != "BENIGN" and malicious_probability >= 0.55:
        prediction = "Malicious"
    elif is_anomaly or malicious_probability >= 0.30:
        prediction = "Suspicious"
    else:
        prediction = "Benign"

    rf_imp_map = dict(zip(FEATURE_NAMES, rf_model.feature_importances_))
    feature_deviations, detected_anomalies = _compute_feature_deviations(
        feature_values, baseline_stats, rf_imp_map
    )

    return {
        "prediction": prediction,
        "attack_category": attack_category,
        "confidence": confidence,
        "malicious_probability": malicious_probability,
        "class_probabilities": class_probs,
        "anomaly_score": anomaly_score,
        "is_anomaly": is_anomaly,
        "feature_deviations": feature_deviations,
        "detected_anomalies": detected_anomalies,
        "model_version": bundle["metrics"]["model_version"],
    }
