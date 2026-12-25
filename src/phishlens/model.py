from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from .features import explain_features, extract_url_features, normalize_url

ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATASET_PATH = ROOT_DIR / "data" / "urls_dataset.csv"
DEFAULT_MODEL_PATH = ROOT_DIR / "models" / "phishlens_model.joblib"
DEFAULT_METRICS_PATH = ROOT_DIR / "models" / "metrics.json"


class LexicalFeatureTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer mapping raw URLs into the 17 lexical/entropy/brand features."""

    def fit(self, X: Any, y: Any = None) -> "LexicalFeatureTransformer":
        return self

    def transform(self, X: Any) -> np.ndarray:
        rows = [extract_url_features(str(url)).as_vector() for url in X]
        return np.asarray(rows, dtype=np.float64)


def build_feature_union() -> FeatureUnion:
    return FeatureUnion(
        [
            (
                "lexical",
                Pipeline([("extract", LexicalFeatureTransformer()), ("scale", StandardScaler())]),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=2,
                    max_features=2500,
                    lowercase=True,
                ),
            ),
        ]
    )


def load_dataset(dataset_path: str | Path = DEFAULT_DATASET_PATH) -> tuple[list[str], list[int]]:
    urls: list[str] = []
    labels: list[int] = []
    with Path(dataset_path).open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            urls.append(row["url"].strip())
            labels.append(int(row["label"]))
    return urls, labels


def train_and_evaluate(
    dataset_path: str | Path = DEFAULT_DATASET_PATH,
    model_path: str | Path = DEFAULT_MODEL_PATH,
    metrics_path: str | Path = DEFAULT_METRICS_PATH,
) -> dict[str, Any]:
    """Compare LogisticRegression and RandomForest pipelines, persist the top model by ROC-AUC."""
    urls, labels = load_dataset(dataset_path)
    X_train, X_test, y_train, y_test = train_test_split(
        urls, labels, test_size=0.25, random_state=42, stratify=labels
    )

    candidates = {
        "logistic_regression": Pipeline(
            [
                ("features", build_feature_union()),
                ("clf", LogisticRegression(max_iter=1000, C=2.0, random_state=42)),
            ]
        ),
        "random_forest": Pipeline(
            [
                ("features", build_feature_union()),
                ("clf", RandomForestClassifier(n_estimators=180, random_state=42, n_jobs=-1)),
            ]
        ),
    }

    results: dict[str, dict[str, float]] = {}
    best_name = ""
    best_score = -1.0
    best_pipeline: Pipeline | None = None

    for name, pipe in candidates.items():
        pipe.fit(X_train, y_train)
        preds = pipe.predict(X_test)
        probs = pipe.predict_proba(X_test)[:, 1]
        metrics = {
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1": round(float(f1_score(y_test, preds, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        }
        results[name] = metrics
        if metrics["roc_auc"] > best_score:
            best_score = metrics["roc_auc"]
            best_name = name
            best_pipeline = pipe

    assert best_pipeline is not None
    # Refit selected architecture on full dataset for deployment artifact
    best_pipeline.fit(urls, labels)

    model_out = Path(model_path)
    model_out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_pipeline, model_out)

    summary: dict[str, Any] = {
        "dataset_size": len(urls),
        "train_size": len(X_train),
        "test_size": len(X_test),
        "selected_model": best_name,
        "models": results,
    }
    metrics_out = Path(metrics_path)
    metrics_out.parent.mkdir(parents=True, exist_ok=True)
    metrics_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def score_url(raw_url: str, pipeline: Pipeline | None = None) -> dict[str, Any]:
    """Classify a URL with ML probability + deterministic heuristic risk indicators."""
    model = pipeline
    if model is None:
        if not DEFAULT_MODEL_PATH.exists():
            train_and_evaluate()
        model = joblib.load(DEFAULT_MODEL_PATH)

    normalized = normalize_url(raw_url)
    features = extract_url_features(normalized)
    ml_prob = float(model.predict_proba([normalized])[0][1])
    reasons = explain_features(features)

    # Blend ML probability with deterministic critical indicators (e.g., IP literal, punycode, typosquatting)
    heuristic_floor = 0.0
    if features.has_ip_literal or features.has_at_symbol:
        heuristic_floor = max(heuristic_floor, 0.72)
    if features.has_punycode or features.matched_brand is not None:
        heuristic_floor = max(heuristic_floor, 0.68)

    risk_prob = max(ml_prob, heuristic_floor)
    risk_score = int(round(risk_prob * 100))

    if risk_score >= 70:
        verdict = "MALICIOUS"
    elif risk_score >= 40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "BENIGN"

    return {
        "url": raw_url.strip(),
        "normalized_url": normalized,
        "risk_score": risk_score,
        "ml_probability": round(ml_prob, 4),
        "verdict": verdict,
        "reasons": reasons,
        "features": features.to_dict(),
    }
