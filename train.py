"""
train.py
Compare three classifiers on synthetic network flow data and save the best.

Models compared:
  Logistic Regression, a linear baseline
  Random Forest, a bagging ensemble
  Gradient Boosting, a boosting ensemble

For each model we run a small hyperparameter search using cross-validation,
scored on F1. F1 is more relevant than accuracy for security data, where a
missed attack is costlier than a false alarm. The best model by cross-validated
F1 is refit and saved as model.joblib.

Usage:
    python train.py
"""

import json
import os
import tempfile
from pathlib import Path

import joblib

os.environ.setdefault(
    "MPLCONFIGDIR",
    str(Path(tempfile.gettempdir()) / "ml-anomaly-matplotlib"),
)

import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    accuracy_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from generate_data import generate_dataset, FEATURES

SEED = 42
MODEL_PATH = "model.joblib"
CV_FOLDS = 5
RESULTS_DIR = Path("docs/results")
METRICS_PATH = RESULTS_DIR / "model_metrics.json"
CONFUSION_MATRIX_PATH = RESULTS_DIR / "confusion_matrix.png"
MODEL_COMPARISON_PATH = RESULTS_DIR / "model_comparison.png"


def build_candidates():
    """Return a list of name, pipeline and param grid for each model."""
    candidates = [
        (
            "Logistic Regression",
            Pipeline([
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1000, random_state=SEED)),
            ]),
            {"clf__C": [0.1, 1.0, 10.0]},
        ),
        (
            "Random Forest",
            Pipeline([
                ("scaler", StandardScaler()),
                ("clf", RandomForestClassifier(random_state=SEED, n_jobs=-1)),
            ]),
            {"clf__n_estimators": [100, 200], "clf__max_depth": [None, 10]},
        ),
        (
            "Gradient Boosting",
            Pipeline([
                ("scaler", StandardScaler()),
                ("clf", GradientBoostingClassifier(random_state=SEED)),
            ]),
            {"clf__n_estimators": [100, 200], "clf__learning_rate": [0.05, 0.1]},
        ),
    ]
    return candidates


def save_model_comparison(results):
    """Save a compact comparison of test metrics for all candidate models."""
    names = [result["name"] for result in results]
    x = np.arange(len(names))
    width = 0.25

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(x - width, [result["precision"] for result in results], width, label="Precision")
    ax.bar(x, [result["recall"] for result in results], width, label="Recall")
    ax.bar(x + width, [result["test_f1"] for result in results], width, label="F1")
    ax.set_title("Attack-class metrics by model")
    ax.set_ylabel("Score")
    ax.set_ylim(0, 1.05)
    ax.set_xticks(x, names, rotation=12)
    ax.legend(loc="lower right")
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(MODEL_COMPARISON_PATH, dpi=160)
    plt.close(fig)


def save_confusion_matrix(estimator, X_test, y_test, model_name):
    """Save the final model's confusion matrix for the report and demo."""
    display = ConfusionMatrixDisplay.from_estimator(
        estimator,
        X_test,
        y_test,
        display_labels=["normal", "attack"],
        cmap="Blues",
        colorbar=False,
    )
    display.ax_.set_title(f"Confusion matrix: {model_name}")
    display.figure_.tight_layout()
    display.figure_.savefig(CONFUSION_MATRIX_PATH, dpi=160)
    plt.close(display.figure_)


def main():
    print("=== Network Anomaly Detector - Training ===\n")

    # Load synthetic data
    df = generate_dataset()
    X = df[FEATURES]
    y = df["label"]

    print(f"Samples: {len(df)}  |  Normal: {(y == 0).sum()}  |  Attack: {(y == 1).sum()}")

    # Split into training and test data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=SEED, stratify=y
    )

    # Compare models with a cross-validated hyperparameter search scored on F1
    print("\n=== Model Comparison, 5-fold CV, scored on F1 ===")
    results = []
    for name, pipeline, param_grid in build_candidates():
        search = GridSearchCV(
            pipeline, param_grid, cv=CV_FOLDS, scoring="f1", n_jobs=-1
        )
        search.fit(X_train, y_train)

        cv_f1 = search.best_score_
        best_estimator = search.best_estimator_

        # Evaluate the tuned model on the held-out test set
        y_pred = best_estimator.predict(X_test)
        test_acc = accuracy_score(y_test, y_pred)
        test_f1 = f1_score(y_test, y_pred)
        precision = precision_score(y_test, y_pred)
        recall = recall_score(y_test, y_pred)

        # Mean confidence on the test set, used as a final tie-breaker
        confidence = best_estimator.predict_proba(X_test).max(axis=1).mean()

        print(f"\n--- {name} ---")
        print(f"Best params: {search.best_params_}")
        print(f"CV F1 train:    {cv_f1:.4f}")
        print(f"Test accuracy:  {test_acc:.4f}")
        print(f"Test F1:        {test_f1:.4f}")
        print(f"Mean confidence: {confidence:.4f}")

        results.append(
            {
                "name": name,
                "cv_f1": cv_f1,
                "test_accuracy": test_acc,
                "precision": precision,
                "recall": recall,
                "test_f1": test_f1,
                "mean_confidence": confidence,
                "best_params": search.best_params_,
                "estimator": best_estimator,
            }
        )

    # Select only on cross-validated training performance. The held-out test
    # set is reserved for the final unbiased report.
    best_result = max(results, key=lambda result: result["cv_f1"])
    results.sort(key=lambda result: result["cv_f1"], reverse=True)
    best_cv_f1 = best_result["cv_f1"]
    best_name = best_result["name"]
    best_pipeline = best_result["estimator"]

    print(f"\n=== Best model: {best_name}, CV F1 {best_cv_f1:.4f} ===")

    # Full report for the chosen model
    y_pred = best_pipeline.predict(X_test)
    print("\nFinal model metrics on test set, 0 is normal and 1 is attack:")
    print(classification_report(y_test, y_pred, target_names=["normal", "attack"], digits=4))

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    serializable_results = [
        {key: value for key, value in result.items() if key != "estimator"}
        for result in results
    ]
    METRICS_PATH.write_text(
        json.dumps(
            {
                "seed": SEED,
                "samples": len(df),
                "test_samples": len(X_test),
                "selected_model": best_name,
                "models": serializable_results,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    save_model_comparison(results)
    save_confusion_matrix(best_pipeline, X_test, y_test, best_name)

    # Save the best model
    joblib.dump(best_pipeline, MODEL_PATH)
    print(f"Model saved to: {MODEL_PATH}")
    print(f"Metrics saved to: {METRICS_PATH}")
    print(f"Figures saved to: {CONFUSION_MATRIX_PATH}, {MODEL_COMPARISON_PATH}")
    print("\nNext step: run python attack.py to test adversarial evasion.")


if __name__ == "__main__":
    main()
