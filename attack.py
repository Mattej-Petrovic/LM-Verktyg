"""
attack.py
Adversarial evasion demo for the network anomaly detector.

Strategy: take a port-scan flow the model correctly flags as ATTACK,
then gradually make it look more like normal traffic by:
  - spreading the scan over a longer duration
  - reducing the packet_rate
  - reducing distinct_ports
  - padding bytes slightly

We perturb the sample in small steps until the model flips to NORMAL.
The goal is to find the MINIMUM change that evades detection.

Usage:
    python attack.py
"""

import sys
import joblib
import numpy as np
import pandas as pd

from generate_data import generate_dataset, FEATURES

MODEL_PATH = "model.joblib"

# Labels for display
CLASS_NAMES = {0: "NORMAL", 1: "ATTACK"}


def predict_with_confidence(pipeline, sample_df):
    """Return (predicted_label, confidence) for a single-row DataFrame."""
    label = pipeline.predict(sample_df)[0]
    proba = pipeline.predict_proba(sample_df)[0]
    confidence = proba[label]
    return int(label), float(confidence)


def print_sample(title: str, row: dict, label: int, confidence: float):
    name = CLASS_NAMES[label]
    print(f"\n{title}")
    print(f"  Prediction:  {name}  (confidence {confidence:.2f})")
    print(f"  Features:")
    for k, v in row.items():
        if isinstance(v, float):
            print(f"    {k:<22} {v:.2f}")
        else:
            print(f"    {k:<22} {v}")


def main():
    print("=== Network Anomaly Detector - Adversarial Attack Demo ===\n")

    # Load model
    try:
        pipeline = joblib.load(MODEL_PATH)
    except FileNotFoundError:
        print(f"ERROR: {MODEL_PATH} not found. Run  python train.py  first.")
        sys.exit(1)

    # Generate the dataset and find a port-scan attack sample correctly classified
    df = generate_dataset()
    X = df[FEATURES]
    y = df["label"]

    # Predict on the full dataset to find a true positive
    preds = pipeline.predict(X)
    # We want: ground truth = 1 (attack) AND prediction = 1 (correctly detected)
    true_positives = df[(y == 1) & (preds == 1)].copy()
    if true_positives.empty:
        print("No correctly-classified attack samples found. Re-train the model.")
        sys.exit(1)

    # Pick the sample with the highest attack confidence for a dramatic flip
    proba = pipeline.predict_proba(true_positives[FEATURES])
    attack_proba = proba[:, 1]
    best_idx = np.argmax(attack_proba)
    original_row = true_positives.iloc[best_idx][FEATURES].to_dict()

    orig_df = pd.DataFrame([original_row])
    orig_label, orig_conf = predict_with_confidence(pipeline, orig_df)
    print_sample("BEFORE (original attack flow):", original_row, orig_label, orig_conf)

    # Adversarial perturbation: iterate gentle nudges toward normal-looking values
    perturbed = original_row.copy()
    flipped = False

    # Perturbation schedule: each step makes the flow look less like a port scan
    # We cap attempts to keep the demo clean.
    for step in range(1, 51):
        # Spread the scan over more time (looks less aggressive)
        perturbed["duration"]          = original_row["duration"]      + step * 2.0
        # Slow the packet rate (blends with normal background noise)
        perturbed["packet_rate"]       = max(0.5, original_row["packet_rate"] - step * 1.5)
        # Contact fewer ports per observation window
        perturbed["distinct_ports"]    = max(1,   int(original_row["distinct_ports"] / (1 + step * 0.15)))
        # Add some padding bytes to look more like a real exchange
        perturbed["src_bytes"]         = original_row["src_bytes"]     + step * 300
        perturbed["dst_bytes"]         = original_row["dst_bytes"]     + step * 150
        # Reduce failed connection ratio slightly
        perturbed["failed_conn_ratio"] = max(0.0, original_row["failed_conn_ratio"] - step * 0.02)

        pert_df = pd.DataFrame([perturbed])
        new_label, new_conf = predict_with_confidence(pipeline, pert_df)

        if new_label == 0:
            flipped = True
            print_sample("AFTER (perturbed - evades detection):", perturbed, new_label, new_conf)
            print(f"\n  Evasion achieved at step {step} (of max 50).")
            break

    if not flipped:
        print("\n  Model did NOT flip within 50 perturbation steps.")
        print("  This model is robust to this evasion strategy -- try a different approach.")

    print("\n--- What changed ---")
    for feat in FEATURES:
        before = original_row[feat]
        after  = perturbed[feat]
        if isinstance(before, float):
            diff = after - before
            print(f"  {feat:<22} {before:>12.2f} -> {after:>10.2f}  (delta {diff:+.2f})")
        else:
            diff = int(after) - int(before)
            print(f"  {feat:<22} {before:>12}  -> {int(after):>10}   (delta {diff:+d})")

    print("\nConclusion: by slowly spreading the scan and reducing port fanout,")
    print("the attacker can make a port scan look like normal traffic to this model.")
    print("How would you make the detector more robust? (Hint: look at VG criteria in README.md)")


if __name__ == "__main__":
    main()
