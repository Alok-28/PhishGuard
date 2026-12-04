<div align="center">

# 🛡️ PhishGuard

**Open-source phishing URL detector with adversarial robustness testing.**

Random Forest + character-level CNN ensemble · homoglyph & typosquat detection · explainable verdicts · attack lab

[**Live demo**](https://phish-guard-sigma-one.vercel.app/) · [How it works](#how-it-works) · [Results](#results) · [Run locally](#run-locally) · [Train your own](#train-your-own-models)

![PhishGuard](docs/hero.png)

</div>

## Why

Most URL classifiers score well on a benchmark, but they fail as soon as an attacker writes `pаypal.com` with a Cyrillic **а**, or `paypa1-secure.com`, or moves the brand into a subdomain.
PhishGuard was built to **measure that failure and fix it**. It attacks its own models with an adversarial URL generator, then retrains them against those attacks. The results are reported on brands the hardened model never saw.

| Explainable verdicts | Attack it yourself |
|---|---|
| ![verdict](docs/verdict.png) | ![attack lab](docs/attack-lab.png) |

## Results

Measured on a held-out test set of **108,018 URLs**, and on **38,842 adversarial URLs** that impersonate brands excluded from retraining.

| Model | Clean accuracy (baseline / hardened) | ROC-AUC (hardened) | Attacks caught (before → after hardening) |
|---|---|---|---|
| Random Forest | 94.1% / 93.6% | 0.984 | 70.1% → 91.6% |
| Char-CNN | 97.8% / 97.6% | 0.996 | 59.0% → 86.7% |
| **Ensemble** | **97.9% / 97.7%** | **0.996** | **63.0% → 92.5%** |

Per attack, the ensemble before → after hardening: homoglyph brand 33% → 100%, typosquat 36% → 94%, combosquat 71% → 100%, chained attacks 64% → 99%.
Benign mimicry is still the hardest case at 64%: a phishing page on a clean-looking domain with no path gives a lexical model very little to go on.
Full tables are in the [model card](deploy/MODEL_CARD.md) and on the app's Performance section.

![performance](docs/performance.png)

## How it works

1. **31 lexical features** (`phishguard/features.py`): lengths, entropy, IP hosts, punycode, bait keywords, suspicious TLDs, plus brand checks. These include Levenshtein distance to 42 high-value brands (typosquats), a homoglyph "skeleton" (`pаypa1` → `paypal`), brand-plus-words domains (combosquats), brands outside the registered domain (`paypal.com.evil.net`), and a registry of each brand's official domains.
2. **Two models**: a Random Forest on the features, and a character-level CNN (PyTorch, trained on a T4 GPU) on the raw URL. The app averages them.
3. **Adversarial generator** (`phishguard/adversarial.py`): ten attacks are homoglyph, homoglyph-brand, typosquat (including brand on a wrong TLD), combosquat, brand-in-subdomain, keyword obfuscation, path shortening, HTTPS upgrade, benign mimicry, and chained combinations. The models are retrained on attacks against half the brands and tested on the other half.
4. **Explanations** (`phishguard/explain.py`): every Random Forest prediction is decomposed along its tree paths, so the contributions sum exactly to the probability. These are shown next to rule-based red flags.

**Data:** [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (235k URLs) + 300k URLs from [ealvaradob/phishing-dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset) + brands' official sites.
PhiUSIIL alone is misleading, because its legitimate URLs are almost all bare homepages. A model trained only on it flags `github.com/user`. The second dataset adds real legitimate deep links. Scheme-less URLs get a scheme by the same rule for both classes, so "has `https://`" can't leak the label.

## Run locally

Requires Python 3.10+ and Node 20+.

```bash
git clone https://github.com/Alok-28/PhishGuard.git && cd PhishGuard
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt

# trained models (~260 MB) — or train your own, see below
hf download Alxk28/phishguard-models --local-dir models

uvicorn api.main:app --port 8000            # API → http://localhost:8000/docs
cd web && npm install && npm run dev        # web app → http://localhost:5173
```

Or with Docker: `docker compose up --build`, then open http://localhost:7860. This serves the API and the built web app from one container.

There is also a Streamlit analyst dashboard: `streamlit run dashboard/app.py --server.headless true`.

### API

| Method | Path | Body |
|---|---|---|
| GET | `/api/health` | |
| GET | `/api/model-info` | metrics, versions, feature list |
| POST | `/api/predict` | `{"url": "...", "variant": "hardened" \| "baseline", "top_k": 8}` |
| POST | `/api/predict/batch` | `{"urls": [...], "variant": "hardened"}` (≤ 500) |
| POST | `/api/attack` | `{"url": "...", "attacks": ["typosquat", ...], "seed": 7}` |

```bash
curl -X POST localhost:8000/api/predict -H "Content-Type: application/json" \
     -d '{"url": "http://paypa1-secure-login.com/verify/account"}'
```

POST endpoints are rate-limited to 60 requests per minute per IP (`PHISHGUARD_RATE_LIMIT`).

## Train your own models

Training runs free on Google Colab:

1. `Compress-Archive -Path phishguard -DestinationPath phishguard_src.zip` (or `zip -r phishguard_src.zip phishguard`)
2. Upload `notebooks/PhishGuard_Colab.ipynb` to [Colab](https://colab.research.google.com), then choose **Runtime → Change runtime type → T4 GPU**.
3. **Run all** and upload the zip when asked. The run takes about 30 minutes.
4. Unzip the downloaded `phishguard_artifacts.zip` into the project root.
5. Run `python scripts/compact_models.py` to create the lightweight versions the API serves.

## Deploy

Everything runs on free tiers, no credit card needed:

| Part | Host | Notes |
|---|---|---|
| Models | Hugging Face Hub ([Alxk28/phishguard-models](https://huggingface.co/Alxk28/phishguard-models)) | downloaded by the API at build time |
| API | Render free web service ([render.yaml](render.yaml), [API docs](https://phishguard-p27l.onrender.com/docs)) | 512 MB RAM; sleeps after 15 min idle, the first request then takes ~1 min |
| Web app | Vercel ([phish-guard-sigma-one.vercel.app](https://phish-guard-sigma-one.vercel.app/), root directory `web`) | env `VITE_API_URL` = your Render URL |

**Fitting in 512 MB.** Loaded with scikit-learn and PyTorch, the models need about 1.2 GB of RAM.
`scripts/compact_models.py` repacks the *same* trained parameters into flat NumPy arrays
([phishguard/compact.py](phishguard/compact.py)): forests as node arrays, the CNN as a NumPy forward pass.
The script checks that predictions and explanations match the originals (max difference ~1e-8).
The API then runs in **~270 MB** without scikit-learn, PyTorch or pandas.

```bash
python scripts/compact_models.py                           # models/*.joblib|pt -> models/*.npz
hf auth login                                              # write token from huggingface.co/settings/tokens
python scripts/upload_models.py Alxk28/phishguard-models
```

Then, on Render, go to **New → Blueprint** and pick this repo. On Vercel, choose **Add New → Project**, import this repo, set **Root Directory** to `web`, and add the `VITE_API_URL` environment variable.

## Project layout

```
phishguard/   core library: features, attacks, CNN, explanations, inference
api/          FastAPI service (also serves the built web app)
web/          React + Vite front end (UI effects from React Bits)
dashboard/    Streamlit analyst dashboard
notebooks/    Colab training notebook (generated by build_notebook.py)
scripts/      compact model conversion + model upload
deploy/       model card
tests/        pytest (core + API)
```

## Limitations

The models only see the URL text, with no page content, DNS, WHOIS or certificates. Expect mistakes, and never use PhishGuard as your only defence.
See the [model card](deploy/MODEL_CARD.md) for details.

## Contributing & license

PRs welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately ([SECURITY.md](SECURITY.md)).

Code is under the [MIT License](LICENSE). The UI components in `web/src/components/reactbits/` come from [React Bits](https://reactbits.dev) under MIT + Commons Clause. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
