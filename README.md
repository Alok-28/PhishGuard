<div align="center">

# 🛡️ PhishGuard

### Spot the forged character before you click.

An open-source phishing URL detector that **attacks itself to get stronger**.<br>
A Random Forest + character-level CNN ensemble, hardened against homoglyphs, typosquats and brand tricks, with an explanation for every verdict.

[![Live demo](https://img.shields.io/badge/Live_demo-phish--guard-ff5a64?style=for-the-badge)](https://phish-guard-sigma-one.vercel.app/)
[![API docs](https://img.shields.io/badge/API-docs-6fa8ff?style=for-the-badge)](https://phishguard-p27l.onrender.com/docs)
[![Models](https://img.shields.io/badge/🤗_Models-Hugging_Face-ffcc4d?style=for-the-badge)](https://huggingface.co/Alxk28/phishguard-models)

[![CI](https://github.com/Alok-28/PhishGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Alok-28/PhishGuard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776ab?logo=python&logoColor=white)
![React](https://img.shields.io/badge/React-19-61dafb?logo=react&logoColor=black)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![PyTorch](https://img.shields.io/badge/PyTorch-ee4c2c?logo=pytorch&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

<img src="docs/hero.png" alt="PhishGuard home page: a URL scanner next to a card showing a Cyrillic look-alike letter" width="100%">

</div>

---

## Contents

- [Why PhishGuard?](#why-phishguard)
- [Features](#features)
- [Results](#results)
- [How it works](#how-it-works)
- [Run it locally](#run-it-locally)
- [API](#api)
- [Train your own models](#train-your-own-models)
- [Deploy for free](#deploy-for-free)
- [Project structure](#project-structure)
- [Limitations](#limitations)
- [Contributing](#contributing) · [License](#license) · [Acknowledgements](#acknowledgements)

## Why PhishGuard?

Most phishing URL classifiers look great on a benchmark and then fail against the tricks real attackers use:

| Trick | Example | Looks like |
|---|---|---|
| Homoglyph | `pаypal.com` (Cyrillic **а**) | `paypal.com` |
| Typosquat | `paypa1.com`, `chhase.org` | `paypal.com`, `chase.com` |
| Combosquat | `wellsfargo-auth.co` | `wellsfargo.com` |
| Brand in subdomain | `paypal.com.secure-verify.xyz` | `paypal.com` |

PhishGuard was built to **measure that failure and fix it**. An adversarial URL generator rewrites phishing links the way an attacker would. The models are retrained on those rewrites, and then tested on **brands they never saw during retraining**. The result: attacks caught rose from **63.0% to 92.5%**, while clean accuracy stayed at **97.7%**.

## Features

- 🔍 **Instant URL scan.** Reads only the link text and never opens the page, so checking a link is safe.
- 🧠 **Two models, one verdict.** A Random Forest on 31 hand-crafted features plus a character-level CNN on the raw URL.
- 🧾 **Explainable verdicts.** Every prediction is broken down per feature (the contributions sum exactly to the probability) and shown next to plain-language red flags.
- ⚔️ **Attack lab.** Paste a phishing link and watch it rewritten 10 ways. Compare which rewrites fool the baseline model and which the hardened one still catches.
- 🛡️ **Adversarially hardened.** Retrained on homoglyphs, typosquats, combosquats, subdomain tricks and more.
- 📱 **Responsive web app.** Built with React and effects from [React Bits](https://reactbits.dev); works on desktop and phones.
- 🪶 **Runs on free hosting.** The trained models are repacked into a NumPy runtime that serves in **~290 MB** instead of 1.2 GB, with identical predictions.
- ✅ **Tested and open.** 41 tests, CI on every push, MIT licensed.

<table>
  <tr>
    <th width="50%">Explainable verdict</th>
    <th width="50%">Attack lab</th>
  </tr>
  <tr>
    <td><img src="docs/verdict.png" alt="Verdict card: 99.9% phishing, with a feature attribution chart and red flags"></td>
    <td><img src="docs/attack-lab.png" alt="Attack lab: ten rewrites of a phishing link scored by the baseline and hardened models"></td>
  </tr>
</table>

<details>
<summary><b>📱 Mobile view</b></summary>
<br>
<img src="docs/mobile.png" alt="PhishGuard on a phone: scanner, verdict and attack lab">
</details>

## Results

All numbers come from a held-out test set of **108,018 URLs** and **38,842 adversarial URLs**. The adversarial URLs impersonate brands that were **excluded from retraining**, so they measure generalisation, not memory.

### Clean test set

| Model | Accuracy | Precision | Recall | False-positive rate | ROC-AUC |
|---|---|---|---|---|---|
| Random Forest | 94.1% | 94.1% | 92.5% | 4.7% | 0.986 |
| Char-CNN | 97.8% | 97.8% | 97.2% | 1.7% | 0.997 |
| Ensemble | 97.9% | 98.0% | 97.3% | 1.6% | 0.997 |
| Random Forest (hardened) | 93.6% | 93.8% | 91.8% | 4.9% | 0.984 |
| Char-CNN (hardened) | 97.6% | 97.7% | 96.8% | 1.8% | 0.996 |
| **Ensemble (hardened)** | **97.7%** | **97.9%** | **96.9%** | **1.7%** | **0.996** |

### Attacks caught, before and after hardening (ensemble)

| Attack | Example idea | Before | After |
|---|---|---|---|
| Homoglyph brand | Cyrillic letters inside a brand name | 33.2% | **100%** |
| Typosquat | `paypa1`, brand on the wrong TLD | 35.9% | **93.8%** |
| Benign mimicry | clean-looking domain, no path | 55.3% | **64.4%** |
| HTTPS upgrade | `http` → `https` | 63.0% | **71.3%** |
| Chained attack | several tricks combined | 64.1% | **99.1%** |
| Homoglyph | look-alike characters anywhere | 69.2% | **100%** |
| Combosquat | `brand-secure-login.com` | 70.7% | **100%** |
| Path shortening | strip the suspicious path | 76.2% | **84.9%** |
| Keyword obfuscation | `l0gin`, `ver1fy` | 95.7% | **95.2%** |
| Brand in subdomain | `paypal.com.evil.net` | 99.6% | **100%** |
| **Overall** | | **63.0%** | **92.5%** |

**Honest caveat:** benign mimicry is still the hardest case. A phishing page on a clean-looking domain with no path gives a URL-only model very little to go on. See [Limitations](#limitations).

<img src="docs/performance.png" alt="Performance section of the app: stat tiles, detection rate by attack, clean test set table">

## How it works

```mermaid
flowchart LR
    U[URL] --> F["31 lexical features<br/>lengths, entropy, punycode,<br/>brand distance, homoglyph skeleton"]
    U --> C["Raw characters<br/>(200-char window)"]
    F --> RF[Random Forest]
    C --> CNN[Character CNN]
    RF --> E((Average))
    CNN --> E
    E --> V[Verdict + probability]
    RF --> X["Tree-path explanation<br/>+ red flags"]
    X --> V
```

1. **Features** ([`phishguard/features.py`](phishguard/features.py)): URL, host and path lengths; entropy; IP hosts; punycode; credential-bait keywords; suspicious TLDs. Plus brand checks against 42 high-value brands:
   - Levenshtein distance (typosquats)
   - a homoglyph "skeleton" (`pаypa1` → `paypal`)
   - brand + words in the domain (combosquats)
   - brands outside the registered domain (`paypal.com.evil.net`)
   - a registry of each brand's official domains
2. **Models:** a Random Forest (scikit-learn) on the features, and a character-level CNN (PyTorch, trained on a free Colab T4 GPU) on the raw URL. The app averages the two.
3. **Adversarial generator** ([`phishguard/adversarial.py`](phishguard/adversarial.py)): 10 attack types. The models are retrained on attacks that use half the brands, and tested on attacks that use the other half.
4. **Explanations** ([`phishguard/explain.py`](phishguard/explain.py)): each Random Forest prediction is decomposed along its decision paths (Saabas), so the feature contributions add up exactly to the probability.
5. **Compact runtime** ([`phishguard/compact.py`](phishguard/compact.py)): the trained forests are repacked into flat NumPy node arrays, and the CNN into a NumPy forward pass. Same parameters, same predictions (max difference ~1e-8, covered by tests). The API needs neither scikit-learn nor PyTorch, and memory drops from **1.2 GB to ~290 MB**.

**Data:** [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (235k URLs) + 300k URLs from [ealvaradob/phishing-dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset) + brands' official sites.
PhiUSIIL alone is misleading: its legitimate URLs are almost all bare homepages, so a model trained only on it flags `github.com/user`. The second dataset adds real legitimate deep links. URLs without a scheme get one by the same rule for both classes, so "has `https://`" can't leak the label.

### Tech stack

| Layer | Tools |
|---|---|
| ML | scikit-learn, PyTorch, NumPy, rapidfuzz, tldextract |
| Training | Google Colab (T4 GPU), pandas |
| Backend | FastAPI, Uvicorn |
| Frontend | React 19, TypeScript, Vite, Recharts, Motion, React Bits |
| Hosting | Vercel (web), Render (API), Hugging Face Hub (models), all on free plans |
| Quality | pytest, GitHub Actions |

## Run it locally

**Requirements:** Python 3.10+ and Node 20+.

```bash
git clone https://github.com/Alok-28/PhishGuard.git
cd PhishGuard

python -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -r requirements-deploy.txt

# download the trained models (~200 MB)
hf download Alxk28/phishguard-models --local-dir models --include "*.npz" "metadata.json"

uvicorn api.main:app --port 8000       # API  → http://localhost:8000/docs
```

In a second terminal:

```bash
cd web
npm install
npm run dev                            # app → http://localhost:5173
```

**Other options:**
- **Docker:** run `docker compose up --build`, then open http://localhost:7860. This serves the API and the built web app from one container.
- **Streamlit analyst dashboard:** run `pip install -r requirements.txt`, then `streamlit run dashboard/app.py`.

## API

Interactive docs are at [`/docs`](https://phishguard-p27l.onrender.com/docs).

| Method | Endpoint | Body |
|---|---|---|
| `GET` | `/api/health` | |
| `GET` | `/api/model-info` | |
| `POST` | `/api/predict` | `{"url": "...", "variant": "hardened", "top_k": 8}` |
| `POST` | `/api/predict/batch` | `{"urls": ["...", "..."], "variant": "hardened"}` (up to 500) |
| `POST` | `/api/attack` | `{"url": "...", "attacks": ["typosquat"], "seed": 7}` |

```bash
curl -X POST https://phishguard-p27l.onrender.com/api/predict \
     -H "Content-Type: application/json" \
     -d '{"url": "http://paypa1-secure-login.com/verify/account"}'
```

```jsonc
{
  "verdict": "phishing",
  "probability": 0.992,
  "scores": { "random_forest": 0.984, "char_cnn": 1.0 },
  "signals": [
    "Domain 'paypa1-secure-login' is 1 edit(s) away from 'paypal'",
    "Brand 'paypal' combined with other words in the domain",
    "4 credential-bait keyword(s) (login, verify, account...)",
    "Not served over HTTPS"
  ],
  "explanation": { "base_rate": 0.5, "features": [ /* per-feature contributions */ ] }
}
```

POST endpoints are rate-limited to 60 requests per minute per IP.

The hosted API runs on a free plan and sleeps after 15 minutes without traffic. The first request after that takes about a minute; the web app shows "Waking server…" while it starts.

## Train your own models

Training runs free on Google Colab and takes about 30 minutes:

1. Zip the library: `zip -r phishguard_src.zip phishguard` (Windows: `Compress-Archive -Path phishguard -DestinationPath phishguard_src.zip`).
2. Open [`notebooks/PhishGuard_Colab.ipynb`](notebooks/PhishGuard_Colab.ipynb) in [Colab](https://colab.research.google.com), then choose **Runtime → Change runtime type → T4 GPU**.
3. Click **Run all** and upload the zip when asked.
4. Unzip the downloaded `phishguard_artifacts.zip` into the project root.
5. Build the lightweight models that the API serves:
   ```bash
   pip install -r requirements.txt
   python scripts/compact_models.py      # models/*.joblib|*.pt → models/*.npz, checked against the originals
   ```

## Deploy for free

| Part | Host | Setup |
|---|---|---|
| Models | Hugging Face Hub | `hf auth login`, then `python scripts/upload_models.py <user>/phishguard-models` |
| API | Render (free web service) | **New → Blueprint** → this repo (uses [`render.yaml`](render.yaml)) |
| Web app | Vercel (Hobby) | Import this repo, set **Root Directory** to `web`, and set `VITE_API_URL` to your Render URL |

Every push to `main` redeploys both automatically. No credit card is needed for any of them.

## Project structure

```
PhishGuard/
├── phishguard/        core library
│   ├── features.py      31 lexical + brand features
│   ├── adversarial.py   10-attack URL generator
│   ├── cnn.py           character CNN (training)
│   ├── compact.py       NumPy runtime for serving
│   ├── explain.py       tree-path explanations
│   └── inference.py     Detector used by the API
├── api/               FastAPI service
├── web/               React + Vite web app
├── dashboard/         Streamlit analyst dashboard
├── notebooks/         Colab training notebook
├── scripts/           compact_models.py, upload_models.py
├── tests/             pytest suite (41 tests)
├── deploy/            model card
└── render.yaml        Render blueprint
```

Run the tests with `pip install -r requirements.txt && pytest -q`.

## Limitations

- **URL text only.** PhishGuard never fetches the page, so it sees no page content, DNS, WHOIS or certificates. A phishing page on a clean, new domain with no path can pass.
- **Brand list.** Brand-specific checks cover 42 popular brands.
- **Not a security product.** Verdicts can be wrong. Use PhishGuard as one signal, never as your only protection.

More detail is in the [model card](deploy/MODEL_CARD.md).

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Found a URL with a wrong verdict? Open a [wrong-verdict issue](https://github.com/Alok-28/PhishGuard/issues/new?template=wrong_verdict.md).
Please report security problems privately, as described in [SECURITY.md](SECURITY.md).

## License

The code is under the [MIT License](LICENSE).
UI components in `web/src/components/reactbits/` come from [React Bits](https://reactbits.dev) under MIT + Commons Clause; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Acknowledgements

- [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (UCI Machine Learning Repository)
- [ealvaradob/phishing-dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset) on Hugging Face
- [React Bits](https://reactbits.dev) for UI effects
- Google Colab, Render, Vercel and Hugging Face for free compute and hosting

<div align="center">
<br>
Built by <a href="https://github.com/Alok-28">Alok Dhawale</a>. If PhishGuard helped you, consider giving it a ⭐
</div>
