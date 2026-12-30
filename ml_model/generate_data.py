"""Generate a realistic synthetic CIC-IDS2017-style network traffic dataset.

Users can replace `ml_model/data/network_traffic.csv` with real CIC-IDS2017 CSV
files; `preprocessing.py` and `train.py` automatically handle both schemas.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from ml_model.features import FEATURE_NAMES

DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_DATASET_PATH = DATA_DIR / "network_traffic.csv"


def _sample_class(rng: np.random.Generator, label: str, n: int) -> pd.DataFrame:
    if label == "BENIGN":
        bytes_out = np.clip(rng.lognormal(mean=2.1, sigma=0.7, size=n), 0.2, 65.0)
        bytes_in = np.clip(rng.lognormal(mean=2.6, sigma=0.65, size=n), 0.5, 95.0)
        duration = np.clip(rng.lognormal(mean=2.0, sigma=0.8, size=n), 0.3, 120.0)
        fwd_pkts = np.clip(rng.normal(140, 65, size=n), 8, 650)
        bwd_pkts = np.clip(rng.normal(175, 80, size=n), 8, 800)
        dst_ports = rng.choice([80, 443, 53, 8080, 5432, 3306, 22], size=n, p=[0.22, 0.42, 0.14, 0.08, 0.06, 0.04, 0.04])
        unique_ips = np.clip(rng.poisson(4, size=n) + 1, 1, 14)
        failed_logins = rng.choice([0, 1, 2], size=n, p=[0.88, 0.09, 0.03])
        conn_freq = np.clip(rng.normal(18, 9, size=n), 2, 60)
        external = rng.choice([0, 1], size=n, p=[0.74, 0.26])
        off_hours = rng.choice([0, 1], size=n, p=[0.89, 0.11])
    elif label == "DDoS":
        bytes_out = np.clip(rng.lognormal(mean=4.8, sigma=0.85, size=n), 20.0, 900.0)
        bytes_in = np.clip(rng.lognormal(mean=3.2, sigma=0.8, size=n), 5.0, 240.0)
        duration = np.clip(rng.lognormal(mean=0.9, sigma=0.7, size=n), 0.1, 30.0)
        fwd_pkts = np.clip(rng.normal(4200, 1400, size=n), 700, 12000)
        bwd_pkts = np.clip(rng.normal(120, 90, size=n), 5, 800)
        dst_ports = rng.choice([80, 443, 8080, 53], size=n, p=[0.42, 0.35, 0.13, 0.10])
        unique_ips = np.clip(rng.poisson(2, size=n) + 1, 1, 10)
        failed_logins = rng.choice([0, 1], size=n, p=[0.95, 0.05])
        conn_freq = np.clip(rng.normal(480, 150, size=n), 130, 1200)
        external = rng.choice([0, 1], size=n, p=[0.12, 0.88])
        off_hours = rng.choice([0, 1], size=n, p=[0.55, 0.45])
    elif label == "PortScan":
        bytes_out = np.clip(rng.lognormal(mean=0.5, sigma=0.6, size=n), 0.1, 18.0)
        bytes_in = np.clip(rng.lognormal(mean=0.3, sigma=0.5, size=n), 0.05, 12.0)
        duration = np.clip(rng.lognormal(mean=-0.3, sigma=0.6, size=n), 0.05, 15.0)
        fwd_pkts = np.clip(rng.normal(620, 240, size=n), 80, 1800)
        bwd_pkts = np.clip(rng.normal(190, 110, size=n), 10, 700)
        dst_ports = rng.choice([21, 22, 23, 25, 80, 135, 445, 1433, 3306, 3389, 5432, 8080], size=n)
        unique_ips = np.clip(rng.normal(46, 18, size=n), 12, 140)
        failed_logins = rng.choice([0, 1, 2, 3], size=n, p=[0.70, 0.16, 0.09, 0.05])
        conn_freq = np.clip(rng.normal(240, 85, size=n), 60, 620)
        external = rng.choice([0, 1], size=n, p=[0.62, 0.38])
        off_hours = rng.choice([0, 1], size=n, p=[0.52, 0.48])
    elif label == "BruteForce":
        bytes_out = np.clip(rng.lognormal(mean=1.7, sigma=0.6, size=n), 0.5, 42.0)
        bytes_in = np.clip(rng.lognormal(mean=1.5, sigma=0.55, size=n), 0.4, 38.0)
        duration = np.clip(rng.lognormal(mean=2.8, sigma=0.7, size=n), 2.0, 220.0)
        fwd_pkts = np.clip(rng.normal(380, 130, size=n), 60, 1100)
        bwd_pkts = np.clip(rng.normal(350, 120, size=n), 50, 1000)
        dst_ports = rng.choice([22, 3389, 21, 443, 8443], size=n, p=[0.42, 0.30, 0.12, 0.10, 0.06])
        unique_ips = np.clip(rng.poisson(2, size=n) + 1, 1, 9)
        failed_logins = np.clip(rng.normal(34, 14, size=n), 8, 95)
        conn_freq = np.clip(rng.normal(135, 45, size=n), 35, 340)
        external = rng.choice([0, 1], size=n, p=[0.35, 0.65])
        off_hours = rng.choice([0, 1], size=n, p=[0.42, 0.58])
    elif label == "DataExfiltration":
        bytes_out = np.clip(rng.lognormal(mean=7.1, sigma=0.65, size=n), 180.0, 4800.0)
        bytes_in = np.clip(rng.lognormal(mean=2.2, sigma=0.65, size=n), 0.8, 70.0)
        duration = np.clip(rng.lognormal(mean=4.2, sigma=0.7, size=n), 15.0, 600.0)
        fwd_pkts = np.clip(rng.normal(2800, 950, size=n), 650, 8500)
        bwd_pkts = np.clip(rng.normal(260, 110, size=n), 30, 900)
        dst_ports = rng.choice([443, 8443, 21, 22, 9001, 53], size=n, p=[0.36, 0.22, 0.12, 0.12, 0.12, 0.06])
        unique_ips = np.clip(rng.poisson(3, size=n) + 1, 1, 15)
        failed_logins = np.clip(rng.poisson(2, size=n), 0, 12)
        conn_freq = np.clip(rng.normal(115, 42, size=n), 30, 320)
        external = rng.choice([0, 1], size=n, p=[0.04, 0.96])
        off_hours = rng.choice([0, 1], size=n, p=[0.28, 0.72])
    else:  # Botnet
        bytes_out = np.clip(rng.lognormal(mean=3.3, sigma=0.75, size=n), 4.0, 260.0)
        bytes_in = np.clip(rng.lognormal(mean=2.9, sigma=0.7, size=n), 3.0, 180.0)
        duration = np.clip(rng.lognormal(mean=3.7, sigma=0.65, size=n), 8.0, 480.0)
        fwd_pkts = np.clip(rng.normal(640, 220, size=n), 120, 1800)
        bwd_pkts = np.clip(rng.normal(520, 190, size=n), 80, 1500)
        dst_ports = rng.choice([443, 6667, 8080, 9001, 4444, 53], size=n, p=[0.28, 0.22, 0.18, 0.12, 0.14, 0.06])
        unique_ips = np.clip(rng.normal(11, 5, size=n), 2, 32)
        failed_logins = np.clip(rng.poisson(3, size=n), 0, 16)
        conn_freq = np.clip(rng.normal(165, 58, size=n), 45, 420)
        external = rng.choice([0, 1], size=n, p=[0.05, 0.95])
        off_hours = rng.choice([0, 1], size=n, p=[0.30, 0.70])

    # Derive consistent flow rate metrics (with slight realistic measurement jitter).
    jitter = rng.normal(1.0, 0.08, size=n)
    flow_bytes_per_sec = np.clip(((bytes_out + bytes_in) * 1024.0) / np.maximum(duration, 0.1) * jitter, 1.0, 250000.0)
    flow_packets_per_sec = np.clip((fwd_pkts + bwd_pkts) / np.maximum(duration, 0.1) * jitter, 0.5, 50000.0)
    avg_packet_size = np.clip(
        ((bytes_out + bytes_in) * 1024.0 * 1024.0) / np.maximum(fwd_pkts + bwd_pkts, 1.0) / 1024.0,
        40.0,
        1500.0,
    )

    df = pd.DataFrame(
        {
            "flow_duration": np.round(duration, 2),
            "total_fwd_packets": np.round(fwd_pkts).astype(int),
            "total_bwd_packets": np.round(bwd_pkts).astype(int),
            "total_bytes_out": np.round(bytes_out, 2),
            "total_bytes_in": np.round(bytes_in, 2),
            "flow_bytes_per_sec": np.round(flow_bytes_per_sec, 2),
            "flow_packets_per_sec": np.round(flow_packets_per_sec, 2),
            "avg_packet_size": np.round(avg_packet_size, 2),
            "dst_port": dst_ports.astype(int),
            "unique_dst_ips": np.round(unique_ips).astype(int),
            "failed_logins": np.round(failed_logins).astype(int),
            "connection_freq": np.round(conn_freq, 1),
            "external_ip_flag": external.astype(int),
            "off_hours_flag": off_hours.astype(int),
            "Label": label,
        }
    )
    return df[FEATURE_NAMES + ["Label"]]


def generate_dataset(output_path: Path = DEFAULT_DATASET_PATH, seed: int = 42) -> Path:
    rng = np.random.default_rng(seed)
    counts = {
        "BENIGN": 3200,
        "DDoS": 650,
        "PortScan": 600,
        "BruteForce": 550,
        "DataExfiltration": 550,
        "Botnet": 450,
    }
    frames = [_sample_class(rng, label, count) for label, count in counts.items()]
    dataset = pd.concat(frames, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)

    # Inject mild realistic measurement noise and borderline corporate backups/retries
    # so evaluation metrics reflect real-world ambiguity rather than trivial 100% separation.
    noise_cols = ["total_bytes_out", "total_bytes_in", "flow_duration", "connection_freq", "flow_bytes_per_sec"]
    for col in noise_cols:
        jitter = rng.normal(1.0, 0.14, size=len(dataset))
        dataset[col] = np.round(np.maximum(0.05, dataset[col] * jitter), 2)

    borderline_idx = rng.choice(len(dataset), size=int(len(dataset) * 0.025), replace=False)
    labels = list(counts.keys())
    dataset.loc[borderline_idx, "Label"] = rng.choice(labels, size=len(borderline_idx), p=[0.42, 0.12, 0.12, 0.12, 0.11, 0.11])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(output_path, index=False)
    return output_path


if __name__ == "__main__":
    path = generate_dataset()
    print(f"Generated synthetic CIC-IDS2017-style dataset at: {path}")
