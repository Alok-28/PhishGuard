"""Upload trained models to a Hugging Face model repo (free).

    hf auth login                                   # once, paste a *write* token
    python scripts/upload_models.py <hf-username>/phishguard-models

The deployed app downloads from this repo at startup (PHISHGUARD_HF_REPO).
"""

import sys
from pathlib import Path

from huggingface_hub import HfApi

ROOT = Path(__file__).resolve().parents[1]


def main(repo_id: str):
    models = ROOT / "models"
    if not list(models.glob("rf_*.joblib")):
        sys.exit(f"No trained models in {models}. Train with the Colab notebook first.")
    api = HfApi()
    api.create_repo(repo_id, repo_type="model", exist_ok=True)
    api.upload_folder(
        repo_id=repo_id,
        repo_type="model",
        folder_path=models,
        allow_patterns=["*.joblib", "*.pt", "*.npz", "*.json"],
        commit_message="Upload PhishGuard models",
    )
    api.upload_file(
        repo_id=repo_id,
        repo_type="model",
        path_or_fileobj=ROOT / "deploy" / "MODEL_CARD.md",
        path_in_repo="README.md",
        commit_message="Model card",
    )
    print(f"Done: https://huggingface.co/{repo_id}")


if __name__ == "__main__":
    if len(sys.argv) != 2 or "/" not in sys.argv[1]:
        sys.exit(__doc__)
    main(sys.argv[1])
