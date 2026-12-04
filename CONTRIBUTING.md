# Contributing to PhishGuard

Thanks for helping! Issues and pull requests are welcome.

## Dev setup

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
pytest -q

cd web && npm install
```

You need trained models in `models/`. Either train them with the Colab notebook, or download the published ones:

```bash
hf download Alxk28/phishguard-models --local-dir models
```

Run the API and the web app in two terminals:

```bash
uvicorn api.main:app --reload --port 8000
cd web && npm run dev            # http://localhost:5173 (proxies /api to :8000)
```

## Guidelines

- **Changing features** (`phishguard/features.py`) changes what the models expect, so retrain with the notebook.
  `Detector` refuses to load models whose `feature_names` don't match the code.
- **New attacks** go in `phishguard/adversarial.py` and must return a URL that is still phishing.
  Add the attack to `ATTACK_NAMES` and add a test.
- The notebook is generated. Edit `notebooks/build_notebook.py`, then run `python notebooks/build_notebook.py`.
- Keep pull requests focused, and make sure `pytest` and `npm run build` pass. CI runs both.

## Reporting false positives / negatives

Open an issue with the URL (defang it, e.g. `hxxp://evil[.]com`), the verdict, and what you expected.
Do not post live credentials or personal data.
