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
N_SCAN    = int(N_ATTACK * 0.50)        # 300
N_DDOS    = int(N_ATTACK * 0.30)        # 180
N_LATERAL = N_ATTACK - N_SCAN - N_DDOS  # 120


def _add_noise(rng: np.random.Generator, df: pd.DataFrame, cols: list, scale: float = 0.05) -> pd.DataFrame:
    """Add Gaussian noise to numeric columns to create realistic class overlap."""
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
    # Wide packet_rate range (0.5-80) so attacks can hide inside it.
    normal = pd.DataFrame({
        "duration":           rng.uniform(1.0, 120.0, N_NORMAL),
        "src_bytes":          rng.exponential(scale=5_000, size=N_NORMAL).clip(200, 80_000),
        "dst_bytes":          rng.exponential(scale=8_000, size=N_NORMAL).clip(200, 150_000),
        "packet_count":       rng.integers(5, 500, N_NORMAL),
        "packet_rate":        rng.uniform(0.5, 80.0, N_NORMAL),
        "distinct_ports":     rng.integers(1, 8, N_NORMAL),
        "failed_conn_ratio":  rng.uniform(0.0, 0.20, N_NORMAL),
        "proto":              rng.choice([6, 17], N_NORMAL, p=[0.8, 0.2]),
        "ttl_mean":           rng.uniform(55, 128, N_NORMAL),
        "inter_arrival_time": rng.exponential(scale=0.1, size=N_NORMAL).clip(0.001, 10.0),
        "label":              0,
        "attack_type":        "normal",
    })

    # --- Port scan ---
    # distinct_ports (4-15) and failed_conn_ratio (0.10-0.30) overlap with normal.
    # packet_rate overlaps with normal (5-70).
    scan = pd.DataFrame({
        "duration":           rng.uniform(0.5, 30.0, N_SCAN),
        "src_bytes":          rng.uniform(40, 2_000, N_SCAN),
        "dst_bytes":          rng.uniform(0, 1_000, N_SCAN),
        "packet_count":       rng.integers(2, 100, N_SCAN),
        "packet_rate":        rng.uniform(5.0, 70.0, N_SCAN),      # overlaps normal (0.5-80)
        "distinct_ports":     rng.integers(4, 15, N_SCAN),         # overlaps normal (1-8)
        "failed_conn_ratio":  rng.uniform(0.10, 0.30, N_SCAN),     # overlaps normal (0-0.20)
        "proto":              rng.choice([6, 17], N_SCAN, p=[0.9, 0.1]),
        "ttl_mean":           rng.uniform(50, 110, N_SCAN),        # overlaps normal (55-128)
        "inter_arrival_time": rng.exponential(scale=0.03, size=N_SCAN).clip(0.001, 3.0),
        "label":              1,
        "attack_type":        "port_scan",
    })

    # --- DDoS ---
    # Split into two sub-populations: 60% high-volume (obvious) and 40% low-and-slow
    # (hidden inside normal traffic range) to force the model to use multiple features.
    n_ddos_high = int(N_DDOS * 0.6)   # 108 — classic high-volume DDoS
    n_ddos_slow = N_DDOS - n_ddos_high # 72  — low-and-slow DDoS, overlaps with normal

    ddos_high = pd.DataFrame({
        "duration":           rng.uniform(0.5, 10.0, n_ddos_high),
        "src_bytes":          rng.exponential(scale=300_000, size=n_ddos_high).clip(50_000, 5_000_000),
        "dst_bytes":          rng.uniform(0, 1_000, n_ddos_high),
        "packet_count":       rng.integers(10_000, 200_000, n_ddos_high),
        "packet_rate":        rng.uniform(2_000, 20_000, n_ddos_high),
        "distinct_ports":     rng.integers(1, 3, n_ddos_high),
        "failed_conn_ratio":  rng.uniform(0.0, 0.15, n_ddos_high),
        "proto":              rng.choice([6, 17], n_ddos_high, p=[0.3, 0.7]),
        "ttl_mean":           rng.uniform(55, 90, n_ddos_high),
        "inter_arrival_time": rng.exponential(scale=0.0005, size=n_ddos_high).clip(0.0001, 0.05),
        "label":              1,
        "attack_type":        "ddos",
    })

    ddos_slow = pd.DataFrame({
        "duration":           rng.uniform(10.0, 60.0, n_ddos_slow),
        "src_bytes":          rng.exponential(scale=8_000, size=n_ddos_slow).clip(500, 60_000),
        "dst_bytes":          rng.uniform(0, 2_000, n_ddos_slow),
        "packet_count":       rng.integers(50, 600, n_ddos_slow),   # overlaps normal (5-500)
        "packet_rate":        rng.uniform(1.0, 60.0, n_ddos_slow),  # overlaps normal (0.5-80)
        "distinct_ports":     rng.integers(1, 4, n_ddos_slow),
        "failed_conn_ratio":  rng.uniform(0.0, 0.10, n_ddos_slow),  # overlaps normal (0-0.20)
        "proto":              rng.choice([6, 17], n_ddos_slow, p=[0.2, 0.8]),  # more UDP than normal
        "ttl_mean":           rng.uniform(55, 95, n_ddos_slow),
        "inter_arrival_time": rng.exponential(scale=0.08, size=n_ddos_slow).clip(0.001, 5.0),
        "label":              1,
        "attack_type":        "ddos",
    })

    # --- Lateral movement ---
    # Hardest to detect — most features overlap with normal by design.
    lateral = pd.DataFrame({
        "duration":           rng.uniform(5.0, 90.0, N_LATERAL),
        "src_bytes":          rng.exponential(scale=4_000, size=N_LATERAL).clip(300, 30_000),
        "dst_bytes":          rng.uniform(100, 8_000, N_LATERAL),
        "packet_count":       rng.integers(10, 400, N_LATERAL),     # overlaps normal (5-500)
        "packet_rate":        rng.uniform(1.0, 40.0, N_LATERAL),    # overlaps normal (0.5-80)
        "distinct_ports":     rng.integers(3, 12, N_LATERAL),       # overlaps normal (1-8)
        "failed_conn_ratio":  rng.uniform(0.05, 0.25, N_LATERAL),   # overlaps normal (0-0.20)
        "proto":              rng.choice([6, 17], N_LATERAL, p=[0.95, 0.05]),
        "ttl_mean":           rng.uniform(55, 128, N_LATERAL),      # identical range to normal
        "inter_arrival_time": rng.exponential(scale=0.06, size=N_LATERAL).clip(0.001, 6.0),
        "label":              1,
        "attack_type":        "lateral_movement",
    })

    # Gaussian noise — lateral gets most (0.25), ddos_high least (0.05)
    noise_cols = ["src_bytes", "dst_bytes", "packet_count", "packet_rate", "inter_arrival_time"]
    normal     = _add_noise(rng, normal,     noise_cols, scale=0.15)
    scan       = _add_noise(rng, scan,       noise_cols, scale=0.15)
    ddos_high  = _add_noise(rng, ddos_high,  noise_cols, scale=0.05)
    ddos_slow  = _add_noise(rng, ddos_slow,  noise_cols, scale=0.20)
    lateral    = _add_noise(rng, lateral,    noise_cols, scale=0.25)

    df = pd.concat([normal, scan, ddos_high, ddos_slow, lateral], ignore_index=True)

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
    print(df[FEATURES].describe().round(2))
