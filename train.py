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

import joblib
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, accuracy_score, f1_score
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from generate_data import generate_dataset, FEATURES

SEED = 42
MODEL_PATH = "model.joblib"
CV_FOLDS = 5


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

        # Mean confidence on the test set, used as a final tie-breaker
        confidence = best_estimator.predict_proba(X_test).max(axis=1).mean()

        print(f"\n--- {name} ---")
        print(f"Best params: {search.best_params_}")
        print(f"CV F1 train:    {cv_f1:.4f}")
        print(f"Test accuracy:  {test_acc:.4f}")
        print(f"Test F1:        {test_f1:.4f}")
        print(f"Mean confidence: {confidence:.4f}")

        results.append((cv_f1, name, best_estimator))

    # Select the best model.
    # On this clean synthetic data several models can reach the same
    # cross-validated F1, so that score alone cannot separate them.
    # We break ties first on the held-out test F1, and then on mean
    # predicted confidence on the test set, preferring the model that
    # classifies with the largest margin rather than one that is barely
    # on the right side of the boundary.
    def selection_key(r):
        cv_f1, name, estimator = r
        proba = estimator.predict_proba(X_test)
        confidence = proba.max(axis=1).mean()
        y_pred = estimator.predict(X_test)
        test_f1 = f1_score(y_test, y_pred)
        return (cv_f1, test_f1, confidence)

    results.sort(key=selection_key, reverse=True)
    best_cv_f1, best_name, best_pipeline = results[0]

    print(f"\n=== Best model: {best_name}, CV F1 {best_cv_f1:.4f} ===")

    # Full report for the chosen model
    y_pred = best_pipeline.predict(X_test)
    print("\nFinal model metrics on test set, 0 is normal and 1 is attack:")
    print(classification_report(y_test, y_pred, target_names=["normal", "attack"], digits=4))

    # Save the best model
    joblib.dump(best_pipeline, MODEL_PATH)
    print(f"Model saved to: {MODEL_PATH}")
    print("\nNext step: run python attack.py to test adversarial evasion.")


if __name__ == "__main__":
    main()