"""Data loading, cleaning, CIC-IDS2017 normalization, and feature preparation."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from ml_model.features import CIC_IDS2017_COLUMN_MAP, FEATURE_NAMES, map_cic_label


def load_and_clean_csv(csv_path: Path) -> tuple[pd.DataFrame, str]:
    """Load either SentinelAI synthetic CSV or a raw CIC-IDS2017 CSV file."""
    raw = pd.read_csv(csv_path, low_memory=False)
    raw.columns = [str(c).strip() for c in raw.columns]

    is_cic_raw = "Flow Duration" in raw.columns
    if is_cic_raw:
        df = raw.rename(columns=CIC_IDS2017_COLUMN_MAP).copy()
        # CIC-IDS2017 stores Flow Duration in microseconds and packet lengths in bytes.
        df["flow_duration"] = pd.to_numeric(df.get("flow_duration", 1.0), errors="coerce") / 1_000_000.0
        df["total_bytes_out"] = pd.to_numeric(df.get("total_bytes_out", 0.0), errors="coerce") / (1024.0 * 1024.0)
        df["total_bytes_in"] = pd.to_numeric(df.get("total_bytes_in", 0.0), errors="coerce") / (1024.0 * 1024.0)
        df["flow_bytes_per_sec"] = pd.to_numeric(df.get("flow_bytes_per_sec", 0.0), errors="coerce") / 1024.0

        # Populate behavioral features not natively present in raw CIC-IDS2017 flow exports.
        if "unique_dst_ips" not in df.columns:
            df["unique_dst_ips"] = 3
        if "failed_logins" not in df.columns:
            df["failed_logins"] = 0
        if "connection_freq" not in df.columns:
            df["connection_freq"] = np.clip(
                pd.to_numeric(df.get("flow_packets_per_sec", 10.0), errors="coerce").fillna(10.0) * 0.5, 1, 1200
            )
        if "external_ip_flag" not in df.columns:
            df["external_ip_flag"] = 0
        if "off_hours_flag" not in df.columns:
            df["off_hours_flag"] = 0
        dataset_type = "CIC-IDS2017 (raw)"
    else:
        df = raw.copy()
        dataset_type = "Synthetic CIC-IDS2017-style"

    label_col = "Label" if "Label" in df.columns else "label"
    if label_col not in df.columns:
        raise ValueError(f"CSV {csv_path} is missing a 'Label' column.")

    df["Label"] = df[label_col].apply(map_cic_label)

    # Coerce features to numeric, replace infinities, fill NaNs with medians.
    for col in FEATURE_NAMES:
        if col not in df.columns:
            df[col] = 0.0
        df[col] = pd.to_numeric(df[col], errors="coerce")
        df[col] = df[col].replace([np.inf, -np.inf], np.nan)
        median = df[col].median()
        df[col] = df[col].fillna(0.0 if np.isnan(median) else median)

    return df[FEATURE_NAMES + ["Label"]].reset_index(drop=True), dataset_type


def prepare_splits(df: pd.DataFrame, test_size: float = 0.2, random_state: int = 42):
    X = df[FEATURE_NAMES].copy()
    y = df["Label"].copy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Baseline statistics computed strictly from BENIGN training rows for explainability.
    benign_train = X_train[y_train == "BENIGN"]
    baseline_stats = {}
    for col in FEATURE_NAMES:
        series = benign_train[col]
        std = float(series.std(ddof=0))
        baseline_stats[col] = {
            "mean": round(float(series.mean()), 4),
            "std": round(std if std > 1e-6 else 1.0, 4),
            "p95": round(float(series.quantile(0.95)), 4),
            "median": round(float(series.median()), 4),
        }

    return X_train, X_test, X_train_scaled, X_test_scaled, y_train, y_test, scaler, baseline_stats
