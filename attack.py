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

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from generate_data import generate_dataset, FEATURES

MODEL_PATH = "model.joblib"
RESULTS_PATH = Path("docs/results/robustness_metrics.json")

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


def per_feature_robustness_test(pipeline, original_row, df):
    """
    Person C — Robustness test (VG criterion).

    Question answered: "For each feature ALONE, how much do I have to move it
    (with all other features frozen) before the model flips ATTACK -> NORMAL?"

    We move each feature toward the MEAN of the normal-class flows (the direction
    that makes the flow look normal), in small steps. We record the change needed
    to flip, expressed as a PERCENTAGE of that feature's normal-class range, so the
    cost is comparable across features that live on very different scales.

    A feature that flips after a SMALL % move is a weak point (cheap to manipulate).
    A feature that never flips on its own = the model does not rely on it alone,
    or is robust to it.
    """
    # Normal-class statistics. We compare against NORMAL flows because the attacker
    # is trying to look normal. These are read live from the data, so this keeps
    # working even if Person A changes the features/data.
    normal = df[df["label"] == 0]
    normal_min = normal[FEATURES].min()
    normal_max = normal[FEATURES].max()
    normal_mean = normal[FEATURES].mean()

    N_STEPS = 200  # resolution of the search; finer = more precise % readings

    print("\n\n=== Per-feature robustness test (Person C) ===")
    print("Moving ONE feature at a time toward normal behaviour, others frozen.\n")
    print(f"  {'feature':<22}{'flipped?':<10}{'change needed (% of normal range)'}")
    print("  " + "-" * 62)

    results = []
    for feat in FEATURES:
        start = float(original_row[feat])
        target = float(normal_mean[feat])          # move toward normal behaviour
        feat_range = float(normal_max[feat] - normal_min[feat])

        trials = []
        for step in range(1, N_STEPS + 1):
            frac = step / N_STEPS
            value = start + (target - start) * frac   # interpolate start -> normal mean

            trial = original_row.copy()               # all other features frozen
            trial[feat] = value
            trials.append(trial)

        predictions = pipeline.predict(pd.DataFrame(trials))
        normal_steps = np.flatnonzero(predictions == 0)
        flipped_at_pct = None
        if normal_steps.size:
            first_step = int(normal_steps[0]) + 1
            value = trials[first_step - 1][feat]
            change_abs = abs(value - start)
            flipped_at_pct = (change_abs / feat_range * 100.0) if feat_range > 0 else 0.0

        if flipped_at_pct is None:
            print(f"  {feat:<22}{'no':<10}{'(never flipped on its own)'}")
            results.append((feat, None))
        else:
            print(f"  {feat:<22}{'YES':<10}{flipped_at_pct:>8.1f} %")
            results.append((feat, flipped_at_pct))

    # Rank the features that DID flip, cheapest first = weakest points.
    flippable = sorted([r for r in results if r[1] is not None], key=lambda r: r[1])
    print("\n  Ranking (cheapest single feature to manipulate first):")
    if flippable:
        for feat, pct in flippable:
            print(f"    {feat:<22}{pct:>8.1f} % of normal range")
    else:
        print("    No single feature flipped the model on its own.")
    print("\n  Interpretation: the feature at the top is the model's weakest point —")
    print("  the smallest single-feature change an attacker needs to evade detection.")

    return results


def combined_minimal_perturbation_test(pipeline, original_row, df):
    """
    Person C — Robustness test, part 2 (VG criterion).

    Test 1 showed no SINGLE feature flips the model. This test answers the
    smarter question:

      Part A: If we move ALL features together from the attack values toward
              normal behaviour, what is the SMALLEST overall move that flips
              the model? (0% = pure attack, 100% = fully normal flow.)
              The lower this number, the easier the model is to fool = less robust.

      Part B: At that flip point, which features are NECESSARY? We restore each
              feature one at a time back to its attack value and check if the model
              flips BACK to ATTACK. If it does, that feature was carrying the attack.
    """
    normal = df[df["label"] == 0]
    normal_mean = normal[FEATURES].mean()

    # --- Part A: smallest overall blend toward normal that flips the model ---
    N_STEPS = 200
    blended_rows = []
    for step in range(1, N_STEPS + 1):
        frac = step / N_STEPS  # 0..1, how far we blend attack -> normal mean
        blended = original_row.copy()
        for feat in FEATURES:
            start = float(original_row[feat])
            target = float(normal_mean[feat])
            blended[feat] = start + (target - start) * frac
        blended_rows.append(blended)

    predictions = pipeline.predict(pd.DataFrame(blended_rows))
    normal_steps = np.flatnonzero(predictions == 0)
    flip_pct = None
    flipped_row = None
    if normal_steps.size:
        first_step = int(normal_steps[0]) + 1
        flip_pct = first_step / N_STEPS * 100.0
        flipped_row = blended_rows[first_step - 1]

    print("\n\n=== Combined minimal-perturbation test (Person C) ===")
    if flip_pct is None:
        print("  Model never flipped even when blended fully toward normal.")
        print("  (Extremely robust to this strategy — unusual; note it.)")
        return None

    print(f"  Model flips to NORMAL when the flow is blended {flip_pct:.1f}% toward")
    print(f"  normal behaviour. (0% = pure attack, 100% = fully normal.)")
    print(f"  -> Robustness reading: lower % = easier to fool = less robust.\n")

    # --- Part B: which features are NECESSARY for the evasion? ---
    print("  Which features carry the attack? (restore one to attack value, does it flip back?)")
    print("  " + "-" * 60)
    necessary = []
    for feat in FEATURES:
        test_row = flipped_row.copy()
        test_row[feat] = original_row[feat]   # undo this one feature
        label, _ = predict_with_confidence(pipeline, pd.DataFrame([test_row]))
        if label == 1:  # flipped back to ATTACK -> this feature was necessary
            print(f"    {feat:<22} NECESSARY (restoring it re-triggers detection)")
            necessary.append(feat)
        else:
            print(f"    {feat:<22} not needed alone")

    print()
    if necessary:
        print(f"  Features that carry the evasion: {', '.join(necessary)}")
    else:
        print("  No single feature is necessary — the evasion is fully distributed.")

    return {"flip_pct": flip_pct, "necessary": necessary}


def _min_flip_pct(pipeline, original_row, normal_mean):
    """
    Smallest blend (0..100%) from the attack values toward normal behaviour
    that flips this model to NORMAL. Returns None if it never flips.
    This is the same measurement as Test 2, factored out so we can reuse it
    against several models. Lower % = easier to fool = less robust.
    """
    N_STEPS = 200
    blended_rows = []
    for step in range(1, N_STEPS + 1):
        frac = step / N_STEPS
        blended = original_row.copy()
        for feat in FEATURES:
            start = float(original_row[feat])
            target = float(normal_mean[feat])
            blended[feat] = start + (target - start) * frac
        blended_rows.append(blended)

    predictions = pipeline.predict(pd.DataFrame(blended_rows))
    normal_steps = np.flatnonzero(predictions == 0)
    if normal_steps.size:
        return (int(normal_steps[0]) + 1) / N_STEPS * 100.0
    return None


def compare_model_robustness(original_row, df):
    """
    Person C — robustness comparison across model types (VG criterion).

    Trains the SAME three candidate models that Person B compares in train.py,
    then runs our evasion robustness test against each. The point: all three may
    score ~100% accuracy on clean data, yet differ in how hard they are to fool.
    Accuracy is not the same as security.

    We import build_candidates() from train.py so this stays in sync with B's
    actual model line-up and we never touch her file.
    """
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score
    try:
        from train import build_candidates, SEED
    except ImportError:
        print("\n(Skip model comparison: train.py has no build_candidates().)")
        return None

    X = df[FEATURES]
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=SEED, stratify=y
    )
    normal_mean = df[df["label"] == 0][FEATURES].mean()

    print("\n\n=== Model robustness comparison (Person C) ===")
    print("Same attack flow, same test, different model types.\n")
    print(f"  {'model':<22}{'test acc':<12}{'flips at (% toward normal)'}")
    print("  " + "-" * 58)

    rows = []
    for name, pipeline, _grid in build_candidates():
        pipeline.fit(X_train, y_train)               # train with default params
        acc = accuracy_score(y_test, pipeline.predict(X_test))
        flip_pct = _min_flip_pct(pipeline, original_row, normal_mean)
        flip_str = f"{flip_pct:.1f} %" if flip_pct is not None else "never flipped"
        print(f"  {name:<22}{acc:<12.4f}{flip_str}")
        rows.append((name, acc, flip_pct))

    # Lowest flip % = easiest to fool = least robust.
    flippable = [r for r in rows if r[2] is not None]
    if flippable:
        easiest = min(flippable, key=lambda r: r[2])
        hardest = max(flippable, key=lambda r: r[2])
        print(f"\n  Easiest to fool: {easiest[0]} (flips at {easiest[2]:.1f}%)")
        print(f"  Hardest to fool: {hardest[0]} (flips at {hardest[2]:.1f}%)")
        print("  Takeaway: similar accuracy, different robustness ->")
        print("  accuracy alone does not tell you how secure a model is.")
    return rows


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
    true_positives = df[
        (y == 1)
        & (preds == 1)
        & (df["attack_type"] == "port_scan")
    ].copy()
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

    # Person C — systematic robustness measurement (VG criterion).
    # Test 1: each feature in isolation. Test 2: combined minimal perturbation.
    per_feature_results = per_feature_robustness_test(pipeline, original_row, df)
    combined_result = combined_minimal_perturbation_test(pipeline, original_row, df)
    # Compare robustness across the three model types Person B evaluates.
    model_results = compare_model_robustness(original_row, df)

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(
        json.dumps(
            {
                "per_feature": [
                    {"feature": feature, "flip_percent_of_normal_range": flip_percent}
                    for feature, flip_percent in per_feature_results
                ],
                "combined": combined_result,
                "models": [
                    {
                        "name": name,
                        "test_accuracy": accuracy,
                        "flip_percent_toward_normal": flip_percent,
                    }
                    for name, accuracy, flip_percent in (model_results or [])
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"\nRobustness metrics saved to: {RESULTS_PATH}")


if __name__ == "__main__":
    main()
