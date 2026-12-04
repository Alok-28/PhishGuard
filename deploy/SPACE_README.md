---
title: PhishGuard
emoji: 🛡️
colorFrom: blue
colorTo: gray
sdk: docker
app_port: 7860
pinned: false
license: mit
short_description: Phishing URL detector with adversarial robustness testing
---

# PhishGuard

Paste a URL and get a phishing verdict with an explanation. You can also attack the detector yourself in the Adversarial Lab.

- **Models:** a Random Forest on 31 lexical features, plus a character-level CNN, combined as an ensemble
- **Hardening:** adversarial retraining against homoglyph, typosquat, combosquat and brand-in-subdomain attacks
- **Explainability:** per-feature attribution for every verdict

Source code, training notebook and docs: https://github.com/Alok-28/PhishGuard

Verdicts are based on the URL text alone and can be wrong. URLs you submit are scored in memory and not stored.
