"""Per-prediction explanations for the Random Forest.

Uses the tree-path decomposition (Saabas): walk each tree from root to leaf and credit
every change in P(phishing) to the feature that was split on. For each tree,
bias + sum(contributions) equals its prediction, so the attributions add up exactly to
the forest's probability. No SHAP dependency needed.
"""

from __future__ import annotations

import numpy as np

from .features import FEATURE_NAMES


def rf_contributions(rf, x: np.ndarray, positive_class: int = 1):
    """x: one row (n_features,). Returns (bias, contributions[n_features], probability)."""
    x = np.asarray(x, dtype=np.float32).reshape(1, -1)
    cls = list(rf.classes_).index(positive_class)
    contrib = np.zeros(x.shape[1])
    bias = 0.0
    for est in rf.estimators_:
        tree = est.tree_
        values = tree.value[:, 0, :]
        values = values / values.sum(axis=1, keepdims=True)  # counts -> fractions (sklearn < 1.4)
        path = est.decision_path(x).indices  # node ids root->leaf (children have larger ids)
        bias += values[path[0], cls]
        for parent, child in zip(path[:-1], path[1:]):
            contrib[tree.feature[parent]] += values[child, cls] - values[parent, cls]
    n = len(rf.estimators_)
    bias, contrib = bias / n, contrib / n
    return bias, contrib, bias + contrib.sum()


def top_contributions(rf, x, k: int = 8):
    # CompactForest (compact.py) computes the same decomposition vectorised over all trees.
    bias, contrib, prob = rf.contributions(x) if hasattr(rf, "contributions") else rf_contributions(rf, x)
    order = np.argsort(-np.abs(contrib))[:k]
    x = np.asarray(x).ravel()
    return {
        "base_rate": float(bias),
        "probability": float(prob),
        "features": [
            {"feature": FEATURE_NAMES[i], "value": float(x[i]), "contribution": float(contrib[i])}
            for i in order
            if abs(contrib[i]) > 1e-6
        ],
    }
