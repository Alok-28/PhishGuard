"""Load trained models and score URLs. Used by the FastAPI service and the Streamlit dashboard."""

from __future__ import annotations

import json
import warnings
from pathlib import Path

import numpy as np

from .adversarial import ATTACK_NAMES, perturb
from .compact import CompactCNN, CompactForest
from .explain import top_contributions
from .features import FEATURE_NAMES, extract_features, features_to_array

VARIANTS = ("hardened", "baseline")


def _signals(feats: dict, meta: dict) -> list[str]:
    """Plain-language red flags, independent of the model, shown next to the verdict."""
    out = []
    brand, p = meta["brand"], meta["parsed"]
    if feats["homoglyph_brand"]:
        out.append(f"Domain '{brand['label']}' imitates '{brand['nearest_brand']}' with look-alike characters")
    elif feats["typosquat_brand"] and brand["distance"] == 0:
        out.append(f"Brand name '{brand['label']}' on a domain the brand does not own ({p.registered_domain})")
    elif feats["typosquat_brand"]:
        out.append(f"Domain '{brand['label']}' is {brand['distance']} edit(s) away from '{brand['nearest_brand']}'")
    if feats["brand_in_domain_combo"]:
        out.append(f"Brand '{brand['combo_brand']}' combined with other words in the domain")
    if feats["brand_in_subdomain_or_path"]:
        out.append(f"Brand '{meta['brand_elsewhere']}' appears outside the real domain ({p.registered_domain})")
    if feats["non_ascii_chars"]:
        out.append(f"{feats['non_ascii_chars']} non-ASCII character(s) in the URL")
    if feats["has_punycode"]:
        out.append("Punycode (xn--) hostname")
    if feats["has_ip_host"]:
        out.append("Raw IP address instead of a domain name")
    if feats["has_at_symbol"]:
        out.append("'@' in URL (the browser ignores everything before it)")
    if feats["is_shortener"]:
        out.append("URL shortener hides the real destination")
    if feats["suspicious_tld"]:
        out.append(f"Top-level domain '.{p.suffix}' is common in abuse")
    if feats["num_suspicious_keywords"]:
        out.append(f"{feats['num_suspicious_keywords']} credential-bait keyword(s) (login, verify, account...)")
    if feats["double_slash_redirect"]:
        out.append("'//' inside the path (possible redirect)")
    if not feats["uses_https"]:
        out.append("Not served over HTTPS")
    if feats["url_length"] > 100:
        out.append(f"Very long URL ({feats['url_length']} characters)")
    return out


class Detector:
    def __init__(self, model_dir: str | Path = "models", threshold: float | None = None):
        self.model_dir = Path(model_dir)
        meta_path = self.model_dir / "metadata.json"
        self.metadata = json.loads(meta_path.read_text()) if meta_path.exists() else {}
        trained_features = self.metadata.get("feature_names")
        if trained_features and trained_features != FEATURE_NAMES:
            raise RuntimeError("models/ were trained with a different feature list than phishguard/features.py; retrain or sync the code.")
        self.threshold = threshold if threshold is not None else self.metadata.get("threshold", 0.5)

        # Prefer the compact NumPy versions (rf_*.npz / cnn_*.npz, see compact.py): same predictions,
        # a fraction of the memory, and no scikit-learn / PyTorch needed at runtime.
        self.rf, self.cnn = {}, {}
        for v in VARIANTS:
            compact, pickled = self.model_dir / f"rf_{v}.npz", self.model_dir / f"rf_{v}.joblib"
            if compact.exists():
                self.rf[v] = CompactForest.load(compact)
            elif pickled.exists():
                import joblib

                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")  # sklearn version mismatch warning is surfaced via /model-info instead
                    self.rf[v] = joblib.load(pickled)
        for v in VARIANTS:
            compact, pt = self.model_dir / f"cnn_{v}.npz", self.model_dir / f"cnn_{v}.pt"
            if compact.exists():
                self.cnn[v] = CompactCNN.load(compact)
            elif pt.exists():
                try:
                    from .cnn import load_cnn

                    self.cnn[v] = CompactCNN.from_torch(load_cnn(pt))
                except ImportError:
                    pass  # torch not installed: RF-only mode
        if not self.rf:
            raise FileNotFoundError(f"No rf_*.npz or rf_*.joblib in {self.model_dir.resolve()}. Train in Colab and copy the models folder here.")

    @property
    def variants(self) -> list[str]:
        return [v for v in VARIANTS if v in self.rf]

    def _variant(self, variant: str | None) -> str:
        if variant in self.rf:
            return variant
        return self.variants[0]

    def _scores(self, urls: list[str], X: np.ndarray, variant: str):
        rf = self.rf[variant]
        cls = list(rf.classes_).index(1)
        rf_p = rf.predict_proba(X)[:, cls]
        cnn_p = None
        if variant in self.cnn:
            cnn_p = self.cnn[variant].predict_proba(urls)
        ens = rf_p if cnn_p is None else (rf_p + cnn_p) / 2
        return rf_p, cnn_p, ens

    def predict(self, url: str, variant: str | None = None, explain: bool = True, top_k: int = 8) -> dict:
        variant = self._variant(variant)
        feats, meta = extract_features(url, return_meta=True)
        x = features_to_array(feats)
        rf_p, cnn_p, ens = self._scores([url], x[None, :], variant)
        prob = float(ens[0])
        result = {
            "url": url,
            "model_variant": variant,
            "verdict": "phishing" if prob >= self.threshold else "legitimate",
            "probability": prob,
            "threshold": self.threshold,
            "scores": {"random_forest": float(rf_p[0]), "char_cnn": None if cnn_p is None else float(cnn_p[0])},
            "signals": _signals(feats, meta),
            "features": feats,
        }
        if explain:
            result["explanation"] = top_contributions(self.rf[variant], x, k=top_k)
        return result

    def predict_batch(self, urls: list[str], variant: str | None = None) -> list[dict]:
        variant = self._variant(variant)
        X = np.stack([features_to_array(extract_features(u)) for u in urls])
        rf_p, cnn_p, ens = self._scores(urls, X, variant)
        return [
            {
                "url": u,
                "verdict": "phishing" if ens[i] >= self.threshold else "legitimate",
                "probability": float(ens[i]),
                "random_forest": float(rf_p[i]),
                "char_cnn": None if cnn_p is None else float(cnn_p[i]),
            }
            for i, u in enumerate(urls)
        ]

    def attack(self, url: str, attacks: list[str] | None = None, seed: int = 7) -> list[dict]:
        """Rewrite `url` with each attack and score every variant under every available model."""
        names = list(attacks or ATTACK_NAMES)
        advs = [perturb(url, name, seed=seed + i) for i, name in enumerate(names)]
        rows = [{"attack": n, "url": a} for n, a in zip(names, advs)]
        # Features are extracted once and every variant scores all URLs in a single batch.
        X = np.stack([features_to_array(extract_features(a)) for a in advs])
        for v in self.variants:
            _, _, ens = self._scores(advs, X, v)
            for row, p in zip(rows, ens):
                row[v] = float(p)
        return rows

    def info(self) -> dict:
        try:
            import sklearn

            runtime = sklearn.__version__
        except ImportError:
            runtime = None
        trained_with = self.metadata.get("versions", {}).get("scikit-learn")
        pickled = any(not isinstance(m, CompactForest) for m in self.rf.values())
        return {
            "runtime": "pickled" if pickled else "compact",
            "variants": self.variants,
            "char_cnn_loaded": sorted(self.cnn),
            "threshold": self.threshold,
            "n_features": len(FEATURE_NAMES),
            "feature_names": FEATURE_NAMES,
            "metrics": self.metadata.get("metrics", {}),
            "trained_at": self.metadata.get("trained_at"),
            "dataset": self.metadata.get("dataset"),
            "sizes": {k: self.metadata.get(k) for k in ("n_train", "n_val", "n_test", "n_adv_train", "n_adv_test")},
            "sklearn_runtime": runtime,
            "sklearn_trained": trained_with,
            "sklearn_mismatch": bool(pickled and trained_with and trained_with != runtime),
        }
