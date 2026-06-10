"""
compare_template.py
Trains the TEMPLATE model and prints a JSON result to stdout.
Called as a subprocess by gui.py — do not run directly for other purposes.
"""

import importlib.util
import json
import sys
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

SEED = 42
BASE_DIR = Path(__file__).parent
RESULTS_DIR = BASE_DIR / "docs" / "results"


def main():
    tpl_gen_path = BASE_DIR / "TEMPLATE" / "generate_data.py"
    spec = importlib.util.spec_from_file_location("tpl_generate_data", tpl_gen_path)
    tpl_gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tpl_gen)

    tpl_df = tpl_gen.generate_dataset()
    tpl_features = tpl_gen.FEATURES
    X_tpl = tpl_df[tpl_features].values
    y_tpl = tpl_df["label"].values

    X_tr, X_te, y_tr, y_te = train_test_split(
        X_tpl, y_tpl, test_size=0.2, random_state=SEED, stratify=y_tpl
    )
    pipe = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(n_estimators=100, random_state=SEED, n_jobs=-1)),
    ])
    pipe.fit(X_tr, y_tr)
    y_pred = pipe.predict(X_te)

    template_metrics = {
        "accuracy":          round(float(accuracy_score(y_te, y_pred)), 4),
        "precision":         round(float(precision_score(y_te, y_pred, zero_division=0)), 4),
        "recall":            round(float(recall_score(y_te, y_pred, zero_division=0)), 4),
        "f1":                round(float(f1_score(y_te, y_pred, zero_division=0)), 4),
        "n_features":        len(tpl_features),
        "n_models_compared": 1,
    }

    our_metrics = None
    metrics_path = RESULTS_DIR / "model_metrics.json"
    if metrics_path.exists():
        saved = json.loads(metrics_path.read_text("utf-8"))
        best = saved["models"][0]
        our_metrics = {
            "accuracy":          round(float(best["test_accuracy"]), 4),
            "precision":         round(float(best["precision"]), 4),
            "recall":            round(float(best["recall"]), 4),
            "f1":                round(float(best["test_f1"]), 4),
            "n_features":        10,
            "n_models_compared": 3,
        }

    print(json.dumps({"template": template_metrics, "ours": our_metrics}))


if __name__ == "__main__":
    main()
