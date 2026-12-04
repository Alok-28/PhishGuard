---
license: mit
tags:
- phishing-detection
- url-classification
- cybersecurity
- adversarial-robustness
- scikit-learn
- pytorch
---

# PhishGuard models

Phishing URL classifiers from [PhishGuard](https://github.com/Alok-28/PhishGuard):

| File | Model |
|---|---|
| `rf_baseline.joblib`, `rf_hardened.joblib` | scikit-learn 1.7.2 Random Forest on 31 lexical URL features |
| `cnn_baseline.pt`, `cnn_hardened.pt` (+ `.json` config) | PyTorch character-level CNN on the raw URL |
| `metadata.json` | feature list, threshold, versions, all metrics below |

The *hardened* models were retrained with adversarially rewritten phishing URLs. The app averages the RF and CNN
probabilities (threshold 0.5). These files are meant to be loaded with the `phishguard` package
(`phishguard.inference.Detector`), because the feature extraction must match exactly.

## Training data

- [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (UCI, CC BY 4.0)
- 300,000 URLs sampled from [ealvaradob/phishing-dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset) (real legitimate deep links)
- Legitimate URLs on 42 brands' official domains

Split: 378,056 train / 54,009 val / 108,018 test, plus 136,293 adversarial training and 38,842 adversarial test URLs.
Trained 2026-12-03T19:59:05+00:00 on Google Colab (T4 GPU for the CNN).

## Results: clean test set

| Model | Accuracy | Precision | Recall | ROC-AUC | FPR |
|---|---|---|---|---|---|
| rf_baseline | 94.1% | 94.1% | 92.5% | 0.986 | 4.7% |
| cnn_baseline | 97.8% | 97.8% | 97.2% | 0.997 | 1.7% |
| ensemble_baseline | 97.9% | 98.0% | 97.3% | 0.997 | 1.6% |
| rf_hardened | 93.6% | 93.8% | 91.8% | 0.984 | 4.9% |
| cnn_hardened | 97.6% | 97.7% | 96.8% | 0.996 | 1.8% |
| ensemble_hardened | 97.7% | 97.9% | 96.9% | 0.996 | 1.7% |

## Results: adversarial test set (attacks on brands held out of retraining)

Share of attacked phishing URLs still detected (ensemble):

| Attack | Baseline | Hardened |
|---|---|---|
| benign_mimicry | 55.3% | 64.4% |
| combosquat | 70.7% | 100.0% |
| homoglyph | 69.2% | 100.0% |
| homoglyph_brand | 33.2% | 100.0% |
| https_upgrade | 63.0% | 71.3% |
| keyword_obfuscation | 95.7% | 95.2% |
| mixed | 64.1% | 99.1% |
| path_shortening | 76.2% | 84.9% |
| subdomain_brand | 99.6% | 100.0% |
| typosquat | 35.9% | 93.8% |
| **overall** | **63.0%** | **92.5%** |

## Limitations

- These models see only the URL string. They have no page content, DNS, WHOIS or certificate data.
- A phishing page on a clean-looking domain with a short path ("benign mimicry") is still hard to catch: 64% detected.
- Brand checks cover 42 brands. Impersonation of other brands relies on the general features.
- The training data reflects phishing seen up to 2024–2026. Accuracy will drift as attacker tactics change.
- Do not use this as the only control for blocking or allowing traffic.
