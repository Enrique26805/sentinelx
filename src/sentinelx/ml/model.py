"""Isolation Forest anomaly model: train, save, load and score.

Isolation Forest in one paragraph: build many random trees. Each tree picks a
random feature and a random split value, again and again, until every row sits
alone in a leaf. A row that is very different from the rest gets isolated
after only a few splits, so it ends up close to the root. Averaged over all
trees, a short path means "anomalous". No labels are needed, which is why it
is called unsupervised.

Trees split on one feature at a time and only compare values within that
feature, so the features do not need scaling (unlike distance-based methods
such as k-nearest neighbours).
"""

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from sentinelx.config import data_path
from sentinelx.ml.features import (
    FEATURE_DESCRIPTIONS,
    FEATURE_NAMES,
    FeatureBuilder,
    Window,
    group_windows,
)
from sentinelx.ml.history import DEFAULT_WEEKS, build_history

MODEL_VERSION = 1
N_ESTIMATORS = 300
RANDOM_STATE = 7
# Flag a window when it is more unusual than 99% of the baseline windows.
# This sets the false-positive rate we are willing to accept on normal data.
DEFAULT_THRESHOLD_PERCENTILE = 99.0
TOP_FEATURES = 3


def default_model_path() -> Path:
    return data_path("models", "anomaly_iforest.joblib")


@dataclass
class AnomalyModel:
    """A trained Isolation Forest plus everything needed to score and explain."""

    forest: IsolationForest
    threshold: float
    baseline_median: list[float]
    baseline_scale: list[float]
    seen_user_sources: set[tuple[str, str]]
    seen_destinations: set[str]
    metadata: dict[str, Any] = field(default_factory=dict)

    # ----- scoring --------------------------------------------------------
    def score_matrix(self, matrix: np.ndarray) -> np.ndarray:
        """Anomaly score per row: higher = more unusual (sign-flipped sklearn score)."""
        return -self.forest.score_samples(matrix)

    def feature_builder(self) -> FeatureBuilder:
        return FeatureBuilder(self.seen_user_sources, self.seen_destinations)

    def score_events(self, auth: list[dict], endpoint: list[dict], flows: list[dict]) -> list[dict]:
        """Score every (IP, hour) window in these events, most unusual first."""
        windows = group_windows(auth, endpoint, flows)
        self.feature_builder().build(windows, learn=False)
        return self.score_windows(windows)

    def score_windows(self, windows: list[Window]) -> list[dict]:
        if not windows:
            return []
        matrix = np.array([w.vector() for w in windows], dtype=float)
        scores = self.score_matrix(matrix)
        results = []
        for window, row, score in zip(windows, matrix, scores, strict=True):
            results.append(
                {
                    **window.summary(),
                    "anomaly_score": round(float(score), 4),
                    "threshold": round(self.threshold, 4),
                    "is_anomaly": bool(score >= self.threshold),
                    "top_features": self.explain(row),
                    "features": dict(window.features),
                    "event_ids": window.event_ids,
                }
            )
        results.sort(key=lambda r: r["anomaly_score"], reverse=True)
        return results

    def explain(self, row: np.ndarray, top: int = TOP_FEATURES) -> list[dict]:
        """Which features are furthest from the baseline, in robust z-scores.

        Isolation Forest does not say *why* a row is unusual, so we add a simple,
        honest explanation: how many "typical spreads" each feature is from the
        baseline median. It describes the window; it is not the forest's logic.
        """
        median = np.array(self.baseline_median)
        scale = np.array(self.baseline_scale)
        z = (row - median) / scale
        order = np.argsort(-np.abs(z))
        explanation = []
        for index in order[:top]:
            if abs(z[index]) < 1.0:
                break
            name = FEATURE_NAMES[index]
            explanation.append(
                {
                    "feature": name,
                    "description": FEATURE_DESCRIPTIONS[name],
                    "value": round(float(row[index]), 4),
                    "baseline_median": round(float(median[index]), 4),
                    "robust_z": round(float(z[index]), 2),
                }
            )
        return explanation

    # ----- persistence ----------------------------------------------------
    def save(self, path: Path | None = None) -> Path:
        path = path or default_model_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)
        card = path.with_suffix(".json")
        card.write_text(json.dumps(self.metadata, indent=2) + "\n", encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: Path | None = None) -> "AnomalyModel":
        """Load a model this project saved. Never load a model file from elsewhere:
        joblib uses pickle, and unpickling an untrusted file can run any code."""
        path = path or default_model_path()
        model = joblib.load(path)
        if not isinstance(model, cls):
            raise TypeError(f"{path} does not contain a SentinelX AnomalyModel.")
        if model.metadata.get("feature_names") != list(FEATURE_NAMES):
            raise ValueError("The saved model uses different features; retrain it.")
        return model


def _robust_scale(matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    median = np.median(matrix, axis=0)
    q75, q25 = np.percentile(matrix, [75, 25], axis=0)
    scale = (q75 - q25) / 1.349  # IQR of a normal distribution = 1.349 standard deviations
    std = matrix.std(axis=0)
    scale = np.where(scale > 0, scale, np.where(std > 0, std, 1.0))
    return median, scale


def train(
    history: dict[str, list[dict]] | None = None,
    *,
    target: dict[str, list[dict]] | None = None,
    weeks: int = DEFAULT_WEEKS,
    threshold_percentile: float = DEFAULT_THRESHOLD_PERCENTILE,
    n_estimators: int = N_ESTIMATORS,
    random_state: int = RANDOM_STATE,
) -> AnomalyModel:
    """Learn what normal looks like and return the model.

    `history` is baseline activity (default: generated normal weeks). `target`
    is optional *unlabelled* activity from the period you want to investigate,
    for example the lab week. Adding it to the training rows matters for
    Isolation Forest: a tree can only split on a feature whose values vary in
    its training data. Features that are always 0 in normal weeks (accounts
    created, encoded PowerShell) are invisible to a forest fitted on the
    baseline alone. Labels are never used, and the alert threshold is still
    set from baseline scores only.
    """
    if not 50.0 <= threshold_percentile < 100.0:
        raise ValueError("threshold_percentile must be between 50 and 100.")
    history = history if history is not None else build_history(weeks)
    windows = group_windows(history["auth"], history["endpoint"], history["flows"])
    if len(windows) < 20:
        raise ValueError("Not enough baseline windows to train on (need at least 20).")
    builder = FeatureBuilder()
    builder.build(windows, learn=True)
    matrix = np.array([w.vector() for w in windows], dtype=float)
    fit_matrix = matrix
    target_windows: list[Window] = []
    if target is not None:
        target_windows = group_windows(target["auth"], target["endpoint"], target["flows"])
        builder.build(target_windows, learn=False)
        if target_windows:
            fit_matrix = np.vstack([matrix, [w.vector() for w in target_windows]])

    forest = IsolationForest(
        n_estimators=n_estimators,
        contamination="auto",
        random_state=random_state,
    )
    forest.fit(fit_matrix)
    train_scores = -forest.score_samples(matrix)
    threshold = float(np.percentile(train_scores, threshold_percentile))
    median, scale = _robust_scale(matrix)

    metadata = {
        "model": "IsolationForest",
        "version": MODEL_VERSION,
        "trained_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "feature_names": list(FEATURE_NAMES),
        "window": "one source IP x one clock hour (UTC)",
        "training_windows": len(windows),
        "unlabelled_target_windows": len(target_windows),
        "fit_on": "baseline + unlabelled target period" if target_windows else "baseline only",
        "training_period": [
            windows[0].start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            windows[-1].end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ],
        "n_estimators": n_estimators,
        "random_state": random_state,
        "threshold_percentile": threshold_percentile,
        "threshold": round(threshold, 6),
    }
    return AnomalyModel(
        forest=forest,
        threshold=threshold,
        baseline_median=median.tolist(),
        baseline_scale=scale.tolist(),
        seen_user_sources=builder.seen_user_sources,
        seen_destinations=builder.seen_destinations,
        metadata=metadata,
    )
