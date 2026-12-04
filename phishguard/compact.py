"""Lightweight runtime versions of the trained models (no scikit-learn or PyTorch needed).

A pickled sklearn forest takes ~450 MB of RAM and PyTorch another ~150 MB, which is too much
for free hosting tiers (512 MB). These classes hold the *same* trained parameters in flat
NumPy arrays and reproduce the original predictions:

* CompactForest: every tree's nodes concatenated into flat arrays (children, split feature,
  threshold, P(phishing) at the node). Thresholds are stored as the largest float32 that is
  <= the original float64 threshold. Inputs are float32 (as in sklearn), so `x <= t` takes
  the same branch as before and the forest returns the same leaves.
* CompactCNN: the char-CNN forward pass (embedding -> conv1d x3 -> ReLU -> global max ->
  MLP) written in NumPy.

Convert once with `python scripts/compact_models.py`. The result is rf_*.npz / cnn_*.npz next
to the originals, and the Detector prefers them.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np

from .cnn_encode import encode

# ----------------------------------------------------------------------------- forest


class CompactForest:
    def __init__(self, left, right, feature, threshold, value, roots):
        self.left, self.right = left, right  # global node ids; -1 at leaves
        self.feature, self.threshold = feature, threshold
        self.value = value  # P(class 1) at every node, float32
        self.roots = roots  # node id of each tree's root
        self.classes_ = np.array([0, 1])

    @classmethod
    def from_sklearn(cls, rf, positive_class: int = 1) -> "CompactForest":
        k = list(rf.classes_).index(positive_class)
        lefts, rights, feats, thrs, vals, roots, offset = [], [], [], [], [], [], 0
        for est in rf.estimators_:
            t = est.tree_
            leaf = t.children_left == -1
            lefts.append(np.where(leaf, -1, t.children_left + offset))
            rights.append(np.where(leaf, -1, t.children_right + offset))
            feats.append(np.where(leaf, 0, t.feature))
            thr32 = t.threshold.astype(np.float32)
            over = thr32.astype(np.float64) > t.threshold  # round down so float32 x <= thr32 <=> x <= thr64
            thr32[over] = np.nextafter(thr32[over], np.float32(-np.inf))
            thrs.append(thr32)
            v = t.value[:, 0, :]
            vals.append((v[:, k] / v.sum(axis=1)).astype(np.float32))
            roots.append(offset)
            offset += t.node_count
        return cls(
            np.concatenate(lefts).astype(np.int32),
            np.concatenate(rights).astype(np.int32),
            np.concatenate(feats).astype(np.int16),
            np.concatenate(thrs),
            np.concatenate(vals),
            np.array(roots, dtype=np.int32),
        )

    def save(self, path: str | Path):
        np.savez(path, left=self.left, right=self.right, feature=self.feature,
                 threshold=self.threshold, value=self.value, roots=self.roots)

    @classmethod
    def load(cls, path: str | Path) -> "CompactForest":
        with np.load(path) as z:
            return cls(z["left"], z["right"], z["feature"], z["threshold"], z["value"], z["roots"])

    def _walk(self, X: np.ndarray, on_step=None) -> np.ndarray:
        """Route every row down every tree at once. Returns leaf ids, shape (n_rows, n_trees)."""
        X = np.asarray(X, dtype=np.float32)
        node = np.broadcast_to(self.roots, (len(X), len(self.roots))).copy()
        rows = np.arange(len(X))[:, None]
        while True:
            inner = self.left[node] != -1
            if not inner.any():
                return node
            go_left = X[rows, self.feature[node]] <= self.threshold[node]
            child = np.where(go_left, self.left[node], self.right[node])
            child = np.where(inner, child, node)
            if on_step is not None:
                on_step(node, child, inner)
            node = child

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        p = self.value[self._walk(X)].astype(np.float64).mean(axis=1)
        return np.stack([1 - p, p], axis=1)

    def contributions(self, x: np.ndarray):
        """Saabas tree-path decomposition for one row: (bias, contributions[n_features], probability)."""
        x = np.asarray(x, dtype=np.float32).reshape(1, -1)
        contrib = np.zeros(x.shape[1])

        def on_step(node, child, inner):
            n, c = node[inner], child[inner]
            np.add.at(contrib, self.feature[n], self.value[c].astype(np.float64) - self.value[n])

        self._walk(x, on_step)
        n_trees = len(self.roots)
        bias = float(self.value[self.roots].astype(np.float64).mean())
        contrib /= n_trees
        return bias, contrib, bias + contrib.sum()


# ----------------------------------------------------------------------------- char-CNN


class CompactCNN:
    def __init__(self, weights: dict[str, np.ndarray], kernels: list[int]):
        self.w, self.kernels = weights, kernels

    @classmethod
    def from_torch(cls, model) -> "CompactCNN":
        sd = {k: v.detach().cpu().numpy().astype(np.float32) for k, v in model.state_dict().items()}
        return cls(sd, list(model.config["kernels"]))

    def save(self, path: str | Path):
        np.savez(path, kernels=np.array(self.kernels), **{k.replace(".", "__"): v for k, v in self.w.items()})

    @classmethod
    def load(cls, path: str | Path) -> "CompactCNN":
        with np.load(path) as z:
            kernels = [int(k) for k in z["kernels"]]
            w = {k.replace("__", "."): z[k] for k in z.files if k != "kernels"}
        return cls(w, kernels)

    def predict_proba(self, urls=None, encoded: np.ndarray | None = None, batch_size: int = 256) -> np.ndarray:
        x = encoded if encoded is not None else encode(urls)
        out = [self._forward(x[i : i + batch_size]) for i in range(0, len(x), batch_size)]
        return np.concatenate(out) if out else np.empty(0, dtype=np.float32)

    def _forward(self, x: np.ndarray) -> np.ndarray:
        w = self.w
        e = w["emb.weight"][x.astype(np.int64)]  # (B, L, E)
        B, L, E = e.shape
        pooled = []
        for i, k in enumerate(self.kernels):
            W, b = w[f"convs.{i}.weight"], w[f"convs.{i}.bias"]  # (F, E, k), (F,)
            pad = k // 2
            ep = np.pad(e, ((0, 0), (pad, pad), (0, 0)))
            win = np.lib.stride_tricks.sliding_window_view(ep, k, axis=1)  # (B, L', E, k)
            h = np.einsum("blek,fek->blf", win, W, optimize=True) + b  # (B, L', F)
            pooled.append(np.maximum(h, 0).max(axis=1))
        h = np.concatenate(pooled, axis=1)
        h = np.maximum(h @ w["head.1.weight"].T + w["head.1.bias"], 0)
        logit = (h @ w["head.4.weight"].T + w["head.4.bias"])[:, 0]
        return (1 / (1 + np.exp(-logit))).astype(np.float32)
