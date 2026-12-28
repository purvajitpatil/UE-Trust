"""The trained bundle: classifiers, anomaly detector and explanations."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap

from . import features, trust
from .schema import CLASSES, NORMAL
from .topology import Topology

# An anomaly without a known signature is weaker evidence than a classified
# attack, so on its own it can push risk no higher than this.
ANOMALY_RISK_CAP = 0.8
UNKNOWN = "unknown_anomaly"
# Per-window counts returned with each score, for the dashboard and database.
SHOWN = ["reg_count_5s", "dereg_count_5s", "auth_count_5s", "auth_fail_count_5s",
         "handover_count_5s", "cell_jumps_5s", "connectivity_changes_5s", "event_count_5s"]


class Bundle:
    def __init__(self, classifiers, primary, detectors, columns, meta, topology):
        self.classifiers = classifiers    # {"random_forest": ..., "xgboost": ...}
        self.primary = primary            # name of the one used for verdicts
        self.detectors = detectors        # {view: (forest, columns, lo, hi)}
        self.columns, self.meta = columns, meta
        self.topology = topology          # distances must match the training ones
        self._explainer = None

    def __getstate__(self):
        return {**self.__dict__, "_explainer": None}

    def save(self, path):
        joblib.dump(self, path, compress=3)

    @staticmethod
    def load(path) -> "Bundle":
        if not Path(path).exists():
            raise FileNotFoundError(f"{path} not found. Run: python -m uetrust.train")
        return joblib.load(path)

    def select(self, name: str):
        """Make another trained classifier decide the verdicts."""
        self.classifiers[name]            # KeyError if there is no such model
        self.primary, self._explainer = name, None

    # -- scoring ----------------------------------------------------------
    def proba(self, X: pd.DataFrame, name=None) -> np.ndarray:
        return self.classifiers[name or self.primary].predict_proba(X[self.columns])

    def anomaly(self, X: pd.DataFrame) -> np.ndarray:
        """0 for ordinary behaviour, 1 for beyond anything seen in benign data."""
        views = [np.clip((-forest.score_samples(X[cols]) - lo) / (hi - lo), 0, 1)
                 for forest, cols, lo, hi in self.detectors.values()]
        return np.max(views, axis=0)

    def risk(self, proba, anomaly):
        return np.maximum(1 - proba[:, CLASSES.index(NORMAL)], ANOMALY_RISK_CAP * anomaly)

    def verdict_names(self, proba, anomaly):
        names = np.array(CLASSES, dtype=object)[proba.argmax(1)]
        names[(names == NORMAL) & (anomaly >= 0.5)] = UNKNOWN
        return names

    # -- explanations -----------------------------------------------------
    def explain(self, X: pd.DataFrame, class_index: int, top=5) -> list[dict]:
        """SHAP contributions to one class, for one row."""
        if self._explainer is None:
            self._explainer = shap.TreeExplainer(self.classifiers[self.primary])
        values = np.asarray(self._explainer.shap_values(X[self.columns]))
        if values.shape[0] != 1:          # (classes, rows, features)
            values = np.moveaxis(values, 0, -1)
        contrib = values[0, :, class_index]
        order = np.argsort(-np.abs(contrib))[:top]
        return [{"feature": self.columns[i], "text": features.describe(self.columns[i]),
                 "value": float(X[self.columns].iloc[0, i]),
                 "contribution": float(contrib[i])} for i in order]

    def score(self, events: list[dict], end: float, prev_trust: float | None = None) -> dict:
        """Score one UE's window that ends at `end`."""
        X = features.latest(events, end, self.topology)
        proba, anomaly = self.proba(X), self.anomaly(X)
        risk = float(self.risk(proba, anomaly)[0])
        verdict = str(self.verdict_names(proba, anomaly)[0])
        score = trust.update(prev_trust, risk)
        lvl = trust.level(score)
        # Explain the likeliest attack even when the verdict is normal, so the
        # reasons always read as "evidence for or against <class>".
        attack = 1 + int(proba[0, 1:].argmax())
        out = {
            "verdict": verdict,
            "confidence": float(anomaly[0] if verdict == UNKNOWN else proba[0].max()),
            "probabilities": {c: float(p) for c, p in zip(CLASSES, proba[0])},
            "anomaly": float(anomaly[0]), "risk": risk,
            "trust": score, "level": lvl, "action": trust.ACTIONS[lvl],
            "explained_class": CLASSES[attack],
            "reasons": self.explain(X, attack),
            "model": self.primary, "trained_on": self.meta["data_source"],
            "counters": {k: float(X[k].iloc[0]) for k in SHOWN},
        }
        return out
