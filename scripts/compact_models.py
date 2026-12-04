"""Convert the trained models to the compact NumPy runtime format (see phishguard/compact.py).

    python scripts/compact_models.py [models_dir]

Writes rf_*.npz and cnn_*.npz next to the originals and checks that they reproduce the
original predictions. Needs scikit-learn + PyTorch once; the served app then needs neither.
"""

import sys
import warnings
from pathlib import Path

import joblib
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishguard.cnn import load_cnn, predict_proba  # noqa: E402
from phishguard.compact import CompactCNN, CompactForest  # noqa: E402
from phishguard.explain import rf_contributions  # noqa: E402
from phishguard.features import extract_features, features_to_array  # noqa: E402

CHECK_URLS = [
    "https://www.google.com/",
    "https://github.com/Alok-28/PhishGuard",
    "https://accounts.google.com/signin",
    "https://en.wikipedia.org/wiki/Phishing",
    "http://paypa1-secure-login.com/verify/account",
    "https://www.pаypal.com/signin",
    "http://paypal.com.secure-verify.xyz/login",
    "http://192.168.10.4/bank/login.php",
    "https://wellsfargo-auth.co/session",
    "http://secure-login-update.xyz/account/verify.php?id=99",
]


def main(model_dir: Path):
    X = np.stack([features_to_array(extract_features(u)) for u in CHECK_URLS])
    for v in ("baseline", "hardened"):
        pkl = model_dir / f"rf_{v}.joblib"
        if pkl.exists():
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                rf = joblib.load(pkl)
            cf = CompactForest.from_sklearn(rf)
            cf.save(model_dir / f"rf_{v}.npz")
            cls = list(rf.classes_).index(1)
            dp = np.abs(rf.predict_proba(X)[:, cls] - cf.predict_proba(X)[:, 1]).max()
            dc = max(np.abs(rf_contributions(rf, x)[1] - cf.contributions(x)[1]).max() for x in X)
            print(f"rf_{v}: {len(cf.value):,} nodes, {len(cf.roots)} trees | max |dP|={dp:.2e} max |d contribution|={dc:.2e}")
            assert dp < 1e-5 and dc < 1e-5, "compact forest disagrees with the original"
            del rf
        pt = model_dir / f"cnn_{v}.pt"
        if pt.exists():
            m = load_cnn(pt)
            cc = CompactCNN.from_torch(m)
            cc.save(model_dir / f"cnn_{v}.npz")
            dp = np.abs(predict_proba(m, CHECK_URLS) - cc.predict_proba(CHECK_URLS)).max()
            print(f"cnn_{v}: max |dP|={dp:.2e}")
            assert dp < 1e-4, "compact CNN disagrees with the original"
    for f in sorted(model_dir.glob("*.npz")):
        print(f"  {f.name:22s} {f.stat().st_size / 2**20:6.1f} MB")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "models")
