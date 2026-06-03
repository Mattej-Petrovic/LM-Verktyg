"""
generate_data.py
Synthetic network flow dataset for anomaly detection training.
Fixed seed ensures fully reproducible, offline, deterministic output.

Features per flow:
  duration         - connection duration in seconds
  src_bytes        - bytes sent by source
  dst_bytes        - bytes sent by destination
  packet_count     - total packets in the flow
  packet_rate      - packets per second
  distinct_ports   - number of distinct destination ports contacted
  failed_conn_ratio- ratio of failed/rejected connections (0.0 to 1.0)

Labels:
  0 = normal
  1 = attack  (port scan, DDoS, or lateral movement)
"""

import numpy as np
import pandas as pd

SEED = 42
N_NORMAL = 1400
N_ATTACK = 600


def generate_dataset() -> pd.DataFrame:
    rng = np.random.default_rng(SEED)

    # --- Normal flows ---
    # Typical web/app traffic: moderate duration, balanced bytes, low ports touched
    normal = pd.DataFrame({
        "duration":          rng.uniform(1.0, 120.0,  N_NORMAL),
        "src_bytes":         rng.uniform(200, 80_000,  N_NORMAL),
        "dst_bytes":         rng.uniform(200, 150_000, N_NORMAL),
        "packet_count":      rng.integers(5, 500,      N_NORMAL),
        "packet_rate":       rng.uniform(0.5, 50.0,   N_NORMAL),
        "distinct_ports":    rng.integers(1, 5,        N_NORMAL),
        "failed_conn_ratio": rng.uniform(0.0, 0.15,   N_NORMAL),
        "label": 0,
    })

    n_scan    = N_ATTACK // 3
    n_ddos    = N_ATTACK // 3
    n_lateral = N_ATTACK - n_scan - n_ddos

    # Port scan: short duration, many distinct ports, high failure rate
    scan = pd.DataFrame({
        "duration":          rng.uniform(0.1, 5.0,     n_scan),
        "src_bytes":         rng.uniform(40, 500,       n_scan),
        "dst_bytes":         rng.uniform(0, 200,        n_scan),
        "packet_count":      rng.integers(2, 30,        n_scan),
        "packet_rate":       rng.uniform(5.0, 60.0,    n_scan),
        "distinct_ports":    rng.integers(50, 1024,    n_scan),
        "failed_conn_ratio": rng.uniform(0.6, 1.0,    n_scan),
        "label": 1,
    })

    # DDoS: extremely high packet rate, large src_bytes, short or long duration
    ddos = pd.DataFrame({
        "duration":          rng.uniform(0.5, 30.0,    n_ddos),
        "src_bytes":         rng.uniform(50_000, 5_000_000, n_ddos),
        "dst_bytes":         rng.uniform(0, 5_000,     n_ddos),
        "packet_count":      rng.integers(5000, 200_000, n_ddos),
        "packet_rate":       rng.uniform(500, 20_000,  n_ddos),
        "distinct_ports":    rng.integers(1, 5,        n_ddos),
        "failed_conn_ratio": rng.uniform(0.0, 0.3,    n_ddos),
        "label": 1,
    })

    # Lateral movement: moderate packet rate, many ports, mid failure rate
    lateral = pd.DataFrame({
        "duration":          rng.uniform(5.0, 60.0,   n_lateral),
        "src_bytes":         rng.uniform(500, 20_000,  n_lateral),
        "dst_bytes":         rng.uniform(100, 5_000,   n_lateral),
        "packet_count":      rng.integers(20, 300,     n_lateral),
        "packet_rate":       rng.uniform(2.0, 20.0,   n_lateral),
        "distinct_ports":    rng.integers(10, 80,     n_lateral),
        "failed_conn_ratio": rng.uniform(0.2, 0.6,   n_lateral),
        "label": 1,
    })

    df = pd.concat([normal, scan, ddos, lateral], ignore_index=True)
    # Shuffle with the same seed for reproducibility
    df = df.sample(frac=1, random_state=SEED).reset_index(drop=True)
    return df


FEATURES = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "packet_count",
    "packet_rate",
    "distinct_ports",
    "failed_conn_ratio",
]

if __name__ == "__main__":
    df = generate_dataset()
    print(f"Dataset: {len(df)} rows, {df['label'].value_counts().to_dict()}")
    print(df.head())
