"""
generate_data.py

Synthetic network flow dataset for anomaly detection training.
Fixed seed ensures fully reproducible, offline, deterministic output.

Features per flow:
  duration           - connection duration in seconds
  src_bytes          - bytes sent by source
  dst_bytes          - bytes sent by destination
  packet_count       - total packets in the flow
  packet_rate        - packets per second
  distinct_ports     - number of distinct destination ports contacted
  failed_conn_ratio  - ratio of failed/rejected connections (0.0 to 1.0)
  proto              - protocol (6=TCP, 17=UDP)
  ttl_mean           - mean time-to-live value
  inter_arrival_time - mean time between packets (seconds)

Labels:
  0 = normal
  1 = attack (port scan, DDoS, or lateral movement)

attack_type column (for multiclass analysis):
  "normal", "port_scan", "ddos", "lateral_movement"
"""

import numpy as np
import pandas as pd

SEED = 42

N_NORMAL = 1400
N_ATTACK = 600

# Realistic split: port scans are most common, lateral movement rarest
N_SCAN    = int(N_ATTACK * 0.50)   # 300 - most common
N_DDOS    = int(N_ATTACK * 0.30)   # 180
N_LATERAL = N_ATTACK - N_SCAN - N_DDOS  # 120 - rarest


def _add_noise(rng: np.random.Generator, df: pd.DataFrame, cols: list, scale: float = 0.05) -> pd.DataFrame:
    """Add small Gaussian noise to numeric columns to create realistic class overlap."""
    df = df.copy()
    for col in cols:
        std = df[col].std()
        if std > 0:
            noise = rng.normal(0, std * scale, len(df))
            df[col] = (df[col] + noise).clip(lower=0)
    return df


def generate_dataset() -> pd.DataFrame:
    rng = np.random.default_rng(SEED)

    # --- Normal flows ---
    # Typical web/app traffic: moderate duration, balanced bytes, low ports touched.
    # src_bytes uses exponential distribution — most flows are small, few are large.
    normal = pd.DataFrame({
        "duration":           rng.uniform(1.0, 120.0, N_NORMAL),
        "src_bytes":          rng.exponential(scale=5_000, size=N_NORMAL).clip(200, 80_000),
        "dst_bytes":          rng.exponential(scale=8_000, size=N_NORMAL).clip(200, 150_000),
        "packet_count":       rng.integers(5, 500, N_NORMAL),
        "packet_rate":        rng.uniform(0.5, 50.0, N_NORMAL),
        "distinct_ports":     rng.integers(1, 5, N_NORMAL),
        "failed_conn_ratio":  rng.uniform(0.0, 0.15, N_NORMAL),
        "proto":              rng.choice([6, 17], N_NORMAL, p=[0.8, 0.2]),
        "ttl_mean":           rng.uniform(60, 128, N_NORMAL),
        "inter_arrival_time": rng.exponential(scale=0.1, size=N_NORMAL).clip(0.001, 10.0),
        "label":              0,
        "attack_type":        "normal",
    })

    # --- Port scan ---
    # Short duration, many distinct ports, high failure rate, small payloads.
    scan = pd.DataFrame({
        "duration":           rng.uniform(0.1, 5.0, N_SCAN),
        "src_bytes":          rng.uniform(40, 500, N_SCAN),
        "dst_bytes":          rng.uniform(0, 200, N_SCAN),
        "failed_conn_ratio":  rng.uniform(0.6, 1.0, N_SCAN),
    # Extremely high packet rate and src_bytes, small dst_bytes, few ports.
    ddos = pd.DataFrame({
        "duration":           rng.uniform(0.5, 30.0, N_DDOS),
        "packet_count":       rng.integers(5_000, 200_000, N_DDOS),
        "packet_rate":        rng.uniform(500, 20_000, N_DDOS),
        "failed_conn_ratio":  rng.uniform(0.0, 0.3, N_DDOS),
        "proto":              rng.choice([6, 17], N_DDOS, p=[0.3, 0.7]),
        "ttl_mean":           rng.uniform(30, 60, N_DDOS),
        "label":              1,
    })

    # --- Lateral movement ---
    # Moderate packet rate, many ports, mid failure rate — deliberately overlaps with normal.
    lateral = pd.DataFrame({
        "duration":           rng.uniform(5.0, 60.0, N_LATERAL),
        "src_bytes":          rng.exponential(scale=3_000, size=N_LATERAL).clip(500, 20_000),
        "packet_count":       rng.integers(20, 300, N_LATERAL),
        "packet_rate":        rng.uniform(2.0, 20.0, N_LATERAL),
        "distinct_ports":     rng.integers(10, 80, N_LATERAL),
        "failed_conn_ratio":  rng.uniform(0.2, 0.6, N_LATERAL),
        "proto":              rng.choice([6, 17], N_LATERAL, p=[0.95, 0.05]),
        "ttl_mean":           rng.uniform(55, 130, N_LATERAL),
        "inter_arrival_time": rng.exponential(scale=0.05, size=N_LATERAL).clip(0.001, 5.0),
        "label":              1,
        "attack_type":        "lateral_movement",
    })

    # Add realistic Gaussian noise to numeric features to create class overlap
    noise_cols = ["src_bytes", "dst_bytes", "packet_count", "packet_rate", "inter_arrival_time"]
    normal  = _add_noise(rng, normal,  noise_cols, scale=0.05)
    scan    = _add_noise(rng, scan,    noise_cols, scale=0.05)
    ddos    = _add_noise(rng, ddos,    noise_cols, scale=0.03)
    lateral = _add_noise(rng, lateral, noise_cols, scale=0.08)  # Most overlap — intentional

    df = pd.concat([normal, scan, ddos, lateral], ignore_index=True)

    # Shuffle with the same seed for reproducibility
    df = df.sample(frac=1, random_state=SEED).reset_index(drop=True)

    # Sanity checks
    assert df["failed_conn_ratio"].between(0, 1).all(), "failed_conn_ratio out of [0,1]"
    assert (df["packet_count"] >= 0).all(), "negative packet_count"
    assert df["label"].isin([0, 1]).all(), "unexpected label value"

    return df


FEATURES = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "packet_count",
    "packet_rate",
    "distinct_ports",
    "failed_conn_ratio",
    "proto",
    "ttl_mean",
    "inter_arrival_time",
]

if __name__ == "__main__":
    df = generate_dataset()
    print(f"Dataset: {len(df)} rows")
    print(f"Labels:  {df['label'].value_counts().to_dict()}")
    print(f"Types:   {df['attack_type'].value_counts().to_dict()}")
    print()
    print(df[FEATURES].describe().round(2))        "dst_bytes":          rng.uniform(100, 5_000, N_LATERAL),
        "attack_type":        "ddos",
        "inter_arrival_time": rng.exponential(scale=0.001, size=N_DDOS).clip(0.0001, 0.1),
        "distinct_ports":     rng.integers(1, 5, N_DDOS),
        "src_bytes":          rng.exponential(scale=500_000, size=N_DDOS).clip(50_000, 5_000_000),
        "dst_bytes":          rng.uniform(0, 5_000, N_DDOS),
    # --- DDoS ---
    })

        "attack_type":        "port_scan",
        "proto":              rng.choice([6, 17], N_SCAN, p=[0.9, 0.1]),
        "label":              1,
        "inter_arrival_time": rng.exponential(scale=0.01, size=N_SCAN).clip(0.001, 1.0),
        "ttl_mean":           rng.uniform(40, 70, N_SCAN),
        "packet_count":       rng.integers(2, 30, N_SCAN),
