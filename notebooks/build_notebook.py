"""Generates PhishGuard_Colab.ipynb. Edit the cells here, then:  python notebooks/build_notebook.py

`--script out.py` writes the non-Colab code cells as a plain script (used for a local smoke test).
"""

import json
import sys
from pathlib import Path

CELLS: list[tuple[str, str, bool]] = []  # (type, source, colab_only)


def md(src):
    CELLS.append(("markdown", src.strip("\n"), False))


def code(src, colab_only=False):
    CELLS.append(("code", src.strip("\n"), colab_only))


md("""
# 🛡️ PhishGuard: Phishing URL Detection with Adversarial Robustness Testing

End-to-end training notebook. Run it in **Google Colab → Runtime → Change runtime type → T4 GPU**.

| Step | What happens | Where it runs |
|---|---|---|
| 1 | Load PhiUSIIL (~235k URLs) + 300k URLs from a Hugging Face set with real legitimate deep links | CPU |
| 2 | Extract 31 lexical URL features | CPU |
| 3 | Train a **Random Forest** on the features | CPU (sklearn) |
| 4 | Train a **character-level CNN** on raw URLs | **T4 GPU** (mixed precision) |
| 5 | Attack both with an **adversarial URL generator** (homoglyphs, typosquats, combosquats, evasion) | CPU |
| 6 | **Adversarial retraining**, re-evaluate on clean and attacked URLs | CPU + GPU |
| 7 | Export `models/` + `reports/` → download → drop into the local project | |

Adversarial test URLs use a **held-out set of brands** the hardened model never saw during
retraining, so the recovered detection rate measures generalisation, not memorisation.
""")

md("## 0 · Setup")
code("!nvidia-smi --query-gpu=name,memory.total --format=csv", colab_only=True)
code('''
# Get the phishguard/ package into this runtime. Option A: clone your GitHub repo.
# Option B: leave REPO_URL empty and upload phishguard_src.zip (see README).
import os
REPO_URL = ""  # e.g. "https://github.com/<you>/PhishGuard.git"

if not os.path.isdir("phishguard"):
    if REPO_URL:
        !git clone -q {REPO_URL} repo && cp -r repo/phishguard .
    else:
        from google.colab import files
        uploaded = files.upload()          # pick phishguard_src.zip
        zip_name = next(iter(uploaded))
        !unzip -q -o "{zip_name}"
assert os.path.isdir("phishguard"), "phishguard/ package not found"
!ls phishguard
''', colab_only=True)
code("""
# Same scikit-learn pin as requirements.txt so the exported Random Forest loads locally.
!pip install -q scikit-learn==1.7.2 tldextract rapidfuzz
""", colab_only=True)

code('''
import json, os, platform, random, time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
import torch
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from phishguard import adversarial, cnn
from phishguard.data import load_hf_urls, load_phiusiil
from phishguard.features import BRANDS, FEATURE_NAMES, extract_batch
from phishguard.metrics import detection_rate, evaluate

SAMPLE = int(os.environ.get("PG_SAMPLE", "0")) or None  # e.g. 40000 for a quick run; None = everything loaded
HF_SAMPLE = int(os.environ.get("PG_HF_SAMPLE", "300000"))  # URLs taken from the 835k Hugging Face set
SEED = 42
RF_TREES = 200
CNN_EPOCHS = int(os.environ.get("PG_CNN_EPOCHS", "6"))
THRESHOLD = 0.5
N_JOBS = os.cpu_count()

MODELS, REPORTS = Path("models"), Path("reports")
MODELS.mkdir(exist_ok=True); REPORTS.mkdir(exist_ok=True)
random.seed(SEED); np.random.seed(SEED); torch.manual_seed(SEED)
DEVICE = cnn.default_device()
print("device:", DEVICE, torch.cuda.get_device_name(0) if DEVICE.type == "cuda" else "")
print("sklearn", sklearn.__version__, "| torch", torch.__version__, "| cpus", N_JOBS)

# Chart palette: series 1 / series 2, plus a recessive grid.
BLUE, ORANGE, GRAY = "#257de0", "#f47230", "#666666"
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
                     "grid.alpha": 0.25, "axes.axisbelow": True, "figure.dpi": 110})
''')

md("## 1 · Data")
code('''
# Two sources: PhiUSIIL (legit = bare homepages) + a sample of the Hugging Face URL set
# (legit = real deep links: wikipedia articles, news stories, forum threads...).
phi = load_phiusiil("data").assign(source="phiusiil")
hf = load_hf_urls("data", sample=HF_SAMPLE, seed=SEED).assign(source="hf_urls")
df = pd.concat([phi, hf], ignore_index=True)
conflicted = df.groupby("url")["is_phishing"].nunique()
df = df[~df.url.isin(conflicted[conflicted > 1].index)].drop_duplicates("url").reset_index(drop=True)
print(df.groupby(["source", "is_phishing"]).size().unstack().rename(columns={0: "legitimate", 1: "phishing"}))
if SAMPLE:
    df = pd.concat([g.sample(min(len(g), SAMPLE // 2), random_state=SEED) for _, g in df.groupby("is_phishing")])
    df = df.reset_index(drop=True)
print(df["is_phishing"].value_counts().rename({0: "legitimate", 1: "phishing"}))

# Sanity check the label direction by eye: the phishing column should look phishy.
pd.set_option("display.max_colwidth", 90); pd.set_option("display.max_columns", 20); pd.set_option("display.width", 200)
display(pd.DataFrame({
    "legitimate": df[df.is_phishing == 0].url.sample(10, random_state=1).values,
    "phishing": df[df.is_phishing == 1].url.sample(10, random_state=1).values,
}))
''')
code('''
train_df, test_df = train_test_split(df, test_size=0.2, stratify=df.is_phishing, random_state=SEED)
train_df, val_df = train_test_split(train_df, test_size=0.125, stratify=train_df.is_phishing, random_state=SEED)
y_train, y_val, y_test = (d.is_phishing.to_numpy() for d in (train_df, val_df, test_df))
print(f"train {len(train_df):,} | val {len(val_df):,} | test {len(test_df):,}")
''')

md("""
### Brand sites

Adds legitimate URLs on brands' **official** domains, including their real sign-in pages
(`accounts.google.com/signin`), so the model doesn't learn "brand + login = phishing".
""")
code('''
from phishguard.augment import brand_urls

official = brand_urls(per_brand=150, seed=SEED)
random.Random(SEED).shuffle(official)
cut1, cut2 = int(len(official) * 0.7), int(len(official) * 0.8)
official_split = {"train": official[:cut1], "val": official[cut1:cut2], "test": official[cut2:]}

def add_brand_sites(d, name, seed):
    extra = pd.DataFrame({"url": official_split[name], "is_phishing": 0, "source": "brand_sites"})
    return pd.concat([d, extra]).drop_duplicates("url").sample(frac=1, random_state=seed).reset_index(drop=True)

train_df, val_df, test_df = (add_brand_sites(d, n, s) for d, n, s in ((train_df, "train", 10), (val_df, "val", 11), (test_df, "test", 12)))
y_train, y_val, y_test = (d.is_phishing.to_numpy() for d in (train_df, val_df, test_df))
print(f"train {len(train_df):,} | val {len(val_df):,} | test {len(test_df):,}")
''')

md("## 2 · Feature extraction")
code('''
t0 = time.time()
X_train = extract_batch(train_df.url, n_jobs=N_JOBS)
X_val = extract_batch(val_df.url, n_jobs=N_JOBS)
X_test = extract_batch(test_df.url, n_jobs=N_JOBS)
print(f"{X_train.shape[1]} features in {time.time() - t0:.0f}s")
pd.DataFrame(X_train[:5], columns=FEATURE_NAMES)
''')

md("## 3 · Random Forest (baseline)")
code('''
def make_rf():
    return RandomForestClassifier(n_estimators=RF_TREES, max_depth=30, min_samples_leaf=2,
                                  class_weight="balanced_subsample", n_jobs=-1, random_state=SEED)

t0 = time.time()
rf_base = make_rf().fit(X_train, y_train)
print(f"trained in {time.time() - t0:.0f}s")
p_rf_base = rf_base.predict_proba(X_test)[:, 1]
m = evaluate(y_test, p_rf_base, THRESHOLD)
print({k: round(v, 4) for k, v in m.items() if k != "confusion"}, m["confusion"])
''')
code('''
imp = pd.Series(rf_base.feature_importances_, index=FEATURE_NAMES).sort_values().tail(15)
fig, ax = plt.subplots(figsize=(7, 5))
ax.barh(imp.index, imp.values, color=BLUE, height=0.7)
ax.set_title("Random Forest: top 15 feature importances (baseline)", loc="left")
ax.set_xlabel("mean decrease in impurity"); ax.grid(axis="y", visible=False)
fig.tight_layout(); fig.savefig(REPORTS / "feature_importance.png"); plt.show()
''')

md("## 4 · Character-level CNN on the T4 GPU")
code('''
E_train, E_val, E_test = cnn.encode(train_df.url.tolist()), cnn.encode(val_df.url.tolist()), cnn.encode(test_df.url.tolist())
cnn_base, hist_base = cnn.train_cnn(E_train, y_train, E_val, y_val, epochs=CNN_EPOCHS, device=DEVICE, seed=SEED)
p_cnn_base = cnn.predict_proba(cnn_base, encoded=E_test)
m = evaluate(y_test, p_cnn_base, THRESHOLD)
print({k: round(v, 4) for k, v in m.items() if k != "confusion"}, m["confusion"])
''')
code('''
h = pd.DataFrame(hist_base)
fig, ax = plt.subplots(figsize=(7, 3.5))
for col, color, name in [("train_loss", BLUE, "train"), ("val_loss", ORANGE, "validation")]:
    ax.plot(h.epoch, h[col], color=color, lw=2, marker="o", ms=5, label=name)
    ax.annotate(name, (h.epoch.iloc[-1], h[col].iloc[-1]), xytext=(6, 0), textcoords="offset points", va="center", color=GRAY)
ax.set_title("Char-CNN loss per epoch (baseline)", loc="left"); ax.set_xlabel("epoch"); ax.set_ylabel("BCE loss")
ax.legend(frameon=False); fig.tight_layout(); fig.savefig(REPORTS / "cnn_training.png"); plt.show()
''')

md("### Clean test set: baseline models")
code('''
p_ens_base = (p_rf_base + p_cnn_base) / 2
clean = {
    "rf_baseline": evaluate(y_test, p_rf_base, THRESHOLD),
    "cnn_baseline": evaluate(y_test, p_cnn_base, THRESHOLD),
    "ensemble_baseline": evaluate(y_test, p_ens_base, THRESHOLD),
}
cols = ["accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate"]
display(pd.DataFrame(clean).T[cols].round(4))

# Accuracy per data source: a model that only works on one dataset's style shows up here.
src = test_df.source.to_numpy()
pd.DataFrame({s: {"n": int((src == s).sum()), "rf": ((p_rf_base[src == s] >= THRESHOLD) == y_test[src == s]).mean(),
                  "cnn": ((p_cnn_base[src == s] >= THRESHOLD) == y_test[src == s]).mean()} for s in np.unique(src)}).T.round(4)
''')

md("""
## 5 · Adversarial attack generator

Brands are split in half. **Test attacks** only impersonate `TEST_BRANDS`; **retraining attacks** only use
`TRAIN_BRANDS`. Attacks are applied to phishing URLs from the matching split, so no attacked URL leaks
across splits.
""")
code('''
brands = BRANDS.copy()
random.Random(SEED).shuffle(brands)
TRAIN_BRANDS, TEST_BRANDS = brands[: len(brands) // 2], brands[len(brands) // 2 :]
print("held-out test brands:", TEST_BRANDS)

test_phish = test_df[test_df.is_phishing == 1].url.tolist()
adv_test = adversarial.generate_adversarial(test_phish, variants_per_url=1, brands=TEST_BRANDS, seed=1)
print(adv_test.attack.value_counts().to_string())
adv_test.sample(10, random_state=3)
''')
code('''
X_adv = extract_batch(adv_test.adversarial, n_jobs=N_JOBS)
E_adv = cnn.encode(adv_test.adversarial.tolist())

def adv_report(p):
    per = adv_test.assign(p=p).groupby("attack")["p"].apply(lambda s: detection_rate(s, THRESHOLD))
    return {"overall": detection_rate(p, THRESHOLD), "per_attack": per.round(4).to_dict()}

a_rf_base = rf_base.predict_proba(X_adv)[:, 1]
a_cnn_base = cnn.predict_proba(cnn_base, encoded=E_adv)
adv = {
    "rf_baseline": adv_report(a_rf_base),
    "cnn_baseline": adv_report(a_cnn_base),
    "ensemble_baseline": adv_report((a_rf_base + a_cnn_base) / 2),
}
print("Detection rate on clean test phishing:", round(detection_rate(p_ens_base[y_test == 1], THRESHOLD), 4))
pd.DataFrame({k: {"overall": v["overall"], **v["per_attack"]} for k, v in adv.items()}).round(3)
''')

md("## 6 · Adversarial retraining (hardening)")
code('''
train_phish = train_df[train_df.is_phishing == 1].url.tolist()
val_phish = val_df[val_df.is_phishing == 1].url.tolist()
adv_train = adversarial.generate_adversarial(train_phish, variants_per_url=1, brands=TRAIN_BRANDS, seed=2)
adv_val = adversarial.generate_adversarial(val_phish, variants_per_url=1, brands=TRAIN_BRANDS, seed=3)
print(f"+{len(adv_train):,} adversarial training URLs, +{len(adv_val):,} validation")

X_train_h = np.vstack([X_train, extract_batch(adv_train.adversarial, n_jobs=N_JOBS)])
y_train_h = np.concatenate([y_train, np.ones(len(adv_train), dtype=int)])
E_train_h = np.vstack([E_train, cnn.encode(adv_train.adversarial.tolist())])
E_val_h = np.vstack([E_val, cnn.encode(adv_val.adversarial.tolist())])
y_val_h = np.concatenate([y_val, np.ones(len(adv_val), dtype=int)])

t0 = time.time()
rf_hard = make_rf().fit(X_train_h, y_train_h)
print(f"RF retrained in {time.time() - t0:.0f}s")
cnn_hard, hist_hard = cnn.train_cnn(E_train_h, y_train_h, E_val_h, y_val_h, epochs=CNN_EPOCHS, device=DEVICE, seed=SEED)
''')
code('''
p_rf_hard = rf_hard.predict_proba(X_test)[:, 1]
p_cnn_hard = cnn.predict_proba(cnn_hard, encoded=E_test)
clean["rf_hardened"] = evaluate(y_test, p_rf_hard, THRESHOLD)
clean["cnn_hardened"] = evaluate(y_test, p_cnn_hard, THRESHOLD)
clean["ensemble_hardened"] = evaluate(y_test, (p_rf_hard + p_cnn_hard) / 2, THRESHOLD)

a_rf_hard = rf_hard.predict_proba(X_adv)[:, 1]
a_cnn_hard = cnn.predict_proba(cnn_hard, encoded=E_adv)
adv["rf_hardened"] = adv_report(a_rf_hard)
adv["cnn_hardened"] = adv_report(a_cnn_hard)
adv["ensemble_hardened"] = adv_report((a_rf_hard + a_cnn_hard) / 2)

print("CLEAN TEST SET")
display(pd.DataFrame(clean).T[cols].round(4))
p_ens_hard = (p_rf_hard + p_cnn_hard) / 2
by_source = {s: {"n": int((src == s).sum()),
                 "ensemble_baseline": float(((p_ens_base[src == s] >= THRESHOLD) == y_test[src == s]).mean()),
                 "ensemble_hardened": float(((p_ens_hard[src == s] >= THRESHOLD) == y_test[src == s]).mean())} for s in np.unique(src)}
print("ACCURACY BY SOURCE")
display(pd.DataFrame(by_source).T.round(4))
print("ADVERSARIAL TEST SET (held-out brands): detection rate")
summary = pd.DataFrame({k: {"overall": v["overall"], **v["per_attack"]} for k, v in adv.items()}).round(3)
display(summary)
''')
code('''
per_b, per_h = adv["ensemble_baseline"]["per_attack"], adv["ensemble_hardened"]["per_attack"]
names = list(per_b)
x = np.arange(len(names)); w = 0.38
fig, ax = plt.subplots(figsize=(10, 4.2))
ax.bar(x - w / 2 - 0.01, [per_b[n] for n in names], w, color=BLUE, label=f"baseline (overall {adv['ensemble_baseline']['overall']:.0%})")
ax.bar(x + w / 2 + 0.01, [per_h[n] for n in names], w, color=ORANGE, label=f"hardened (overall {adv['ensemble_hardened']['overall']:.0%})")
ax.set_xticks(x, [n.replace("_", "\\n") for n in names], fontsize=9)
ax.set_ylim(0, 1.05); ax.yaxis.set_major_formatter(plt.matplotlib.ticker.PercentFormatter(1.0))
ax.set_ylabel("attacked phishing URLs detected"); ax.grid(axis="x", visible=False)
ax.set_title("Ensemble detection rate per attack: baseline vs adversarially retrained", loc="left")
ax.legend(frameon=False, loc="lower right"); fig.tight_layout()
fig.savefig(REPORTS / "adversarial_robustness.png"); plt.show()
''')

md("""
## 7 · Export

Writes `models/` (2 Random Forests, 2 CNNs, metadata) and `reports/` (charts), then zips them for download.
Unzip `phishguard_artifacts.zip` in the root of your local PhishGuard project.
""")
code('''
joblib.dump(rf_base, MODELS / "rf_baseline.joblib", compress=3)
joblib.dump(rf_hard, MODELS / "rf_hardened.joblib", compress=3)
cnn.save_cnn(cnn_base.cpu(), MODELS / "cnn_baseline.pt")
cnn.save_cnn(cnn_hard.cpu(), MODELS / "cnn_hardened.pt")

metadata = {
    "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "dataset": f"PhiUSIIL (UCI #967) + {HF_SAMPLE:,} URLs from ealvaradob/phishing-dataset + brand sites" + (f", stratified sample of {SAMPLE:,}" if SAMPLE else ""),
    "n_train": int(len(train_df)), "n_val": int(len(val_df)), "n_test": int(len(test_df)),
    "n_adv_train": int(len(adv_train)), "n_adv_test": int(len(adv_test)),
    "threshold": THRESHOLD,
    "feature_names": FEATURE_NAMES,
    "train_brands": TRAIN_BRANDS, "test_brands": TEST_BRANDS,
    "versions": {"python": platform.python_version(), "scikit-learn": sklearn.__version__,
                 "torch": torch.__version__, "numpy": np.__version__},
    "cnn_history": {"baseline": hist_base, "hardened": hist_hard},
    "metrics": {"clean": clean, "adversarial": adv, "by_source": by_source},
}
(MODELS / "metadata.json").write_text(json.dumps(metadata, indent=2))
adv_test.to_csv(REPORTS / "adversarial_test_set.csv", index=False)
for f in sorted(MODELS.iterdir()):
    print(f"{f.name:28s} {f.stat().st_size / 1e6:7.1f} MB")
''')
code('''
!zip -q -r phishguard_artifacts.zip models reports
from google.colab import files
files.download("phishguard_artifacts.zip")
# Alternative for large files: copy to Google Drive
# from google.colab import drive; drive.mount("/content/drive")
# !cp phishguard_artifacts.zip /content/drive/MyDrive/
''', colab_only=True)


def build_notebook(path: Path):
    cells = []
    for kind, src, _ in CELLS:
        lines = src.splitlines(keepends=True)
        cell = {"cell_type": kind, "metadata": {}, "source": lines}
        if kind == "code":
            cell.update(execution_count=None, outputs=[])
        cells.append(cell)
    nb = {
        "cells": cells,
        "metadata": {
            "accelerator": "GPU",
            "colab": {"gpuType": "T4", "provenance": [], "name": "PhishGuard_Colab.ipynb"},
            "kernelspec": {"display_name": "Python 3", "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 0,
    }
    path.write_text(json.dumps(nb, indent=1, ensure_ascii=False), encoding="utf-8")
    print("wrote", path)


def build_script(path: Path):
    body = ["from IPython.display import display  # noqa", "import matplotlib; matplotlib.use('Agg')"]
    for kind, src, colab_only in CELLS:
        if kind == "code" and not colab_only:
            body.append(src)
    path.write_text("\n\n".join(body) + "\n", encoding="utf-8")
    print("wrote", path)


if __name__ == "__main__":
    here = Path(__file__).parent
    if len(sys.argv) == 3 and sys.argv[1] == "--script":
        build_script(Path(sys.argv[2]))
    else:
        build_notebook(here / "PhishGuard_Colab.ipynb")
