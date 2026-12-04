"""The compact NumPy runtime must reproduce the scikit-learn / PyTorch models exactly."""

import numpy as np
import pytest

from phishguard.compact import CompactCNN, CompactForest
from phishguard.explain import rf_contributions

URLS = ["https://www.google.com/", "http://paypa1-secure-login.com/verify", "https://www.pаypal.com/x", ""]


@pytest.fixture(scope="module")
def forest_and_data():
    from sklearn.ensemble import RandomForestClassifier

    rng = np.random.default_rng(0)
    X = rng.normal(size=(600, 6)).astype(np.float32)
    X[:, 3] = rng.integers(0, 3, size=600)  # discrete feature -> many ties at thresholds
    y = (X[:, 0] + X[:, 3] > 0.8).astype(int)
    rf = RandomForestClassifier(n_estimators=15, random_state=0).fit(X, y)
    return rf, rng.normal(size=(200, 6)).astype(np.float32)


def test_forest_probabilities_match(forest_and_data, tmp_path):
    rf, X = forest_and_data
    cf = CompactForest.from_sklearn(rf)
    cf.save(tmp_path / "rf.npz")
    cf = CompactForest.load(tmp_path / "rf.npz")
    np.testing.assert_allclose(cf.predict_proba(X), rf.predict_proba(X), atol=1e-6)
    # inputs that sit exactly on split thresholds take the same branch
    t = rf.estimators_[0].tree_
    on_thr = np.zeros((1, 6), np.float32)
    on_thr[0, t.feature[0]] = np.float32(t.threshold[0])
    np.testing.assert_allclose(cf.predict_proba(on_thr), rf.predict_proba(on_thr), atol=1e-6)


def test_forest_contributions_match(forest_and_data):
    rf, X = forest_and_data
    cf = CompactForest.from_sklearn(rf)
    for x in X[:10]:
        b1, c1, p1 = rf_contributions(rf, x)
        b2, c2, p2 = cf.contributions(x)
        assert abs(b1 - b2) < 1e-6 and abs(p1 - p2) < 1e-6
        np.testing.assert_allclose(c1, c2, atol=1e-6)


def test_cnn_matches_torch(tmp_path):
    torch = pytest.importorskip("torch")
    from phishguard.cnn import CharCNN, predict_proba

    torch.manual_seed(0)
    model = CharCNN().eval()
    cc = CompactCNN.from_torch(model)
    cc.save(tmp_path / "cnn.npz")
    cc = CompactCNN.load(tmp_path / "cnn.npz")
    np.testing.assert_allclose(cc.predict_proba(URLS), predict_proba(model, URLS), atol=1e-5)
