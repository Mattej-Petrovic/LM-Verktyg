"""
train.py
Train a Random Forest classifier on synthetic network flow data.
Prints accuracy, precision, recall, and F1 score, then saves the model.

Usage:
    python train.py
"""

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from generate_data import generate_dataset, FEATURES

SEED = 42
MODEL_PATH = "model.joblib"


def main():
    print("=== Network Anomaly Detector - Training ===\n")

    # Load synthetic data
    df = generate_dataset()
    X = df[FEATURES]
    y = df["label"]

    print(f"Samples: {len(df)}  |  Normal: {(y == 0).sum()}  |  Attack: {(y == 1).sum()}")

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=SEED, stratify=y
    )

    # Pipeline: scaler + classifier
    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf",    RandomForestClassifier(n_estimators=100, random_state=SEED, n_jobs=-1)),
    ])

    pipeline.fit(X_train, y_train)

    # Evaluate
    y_pred = pipeline.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)

    print(f"\nTest set size: {len(X_test)}")
    print(f"Accuracy:  {accuracy:.4f}\n")
    print("Detailed metrics (0=normal, 1=attack):")
    print(classification_report(y_test, y_pred, target_names=["normal", "attack"], digits=4))

    # Save model
    joblib.dump(pipeline, MODEL_PATH)
    print(f"Model saved to: {MODEL_PATH}")
    print("\nNext step: run  python attack.py  to test adversarial evasion.")


if __name__ == "__main__":
    main()
