"""Deploy PhishGuard to a free Hugging Face Space (Docker SDK, CPU basic).

    hf auth login                                   # once, paste a *write* token
    python scripts/deploy_space.py <hf-username>/phishguard <hf-username>/phishguard-models

Creates the Space if needed, sets PHISHGUARD_HF_REPO so the app downloads the models
at startup, and uploads the source. Hugging Face then builds the Dockerfile.
"""

import shutil
import sys
import tempfile
from pathlib import Path

from huggingface_hub import HfApi

ROOT = Path(__file__).resolve().parents[1]
INCLUDE = ["Dockerfile", "requirements-deploy.txt", "LICENSE", "phishguard", "api", "web"]
SKIP = shutil.ignore_patterns("node_modules", "dist", "__pycache__", "*.pyc")


def main(space_id: str, model_repo: str):
    api = HfApi()
    api.create_repo(space_id, repo_type="space", space_sdk="docker", exist_ok=True)
    api.add_space_variable(space_id, "PHISHGUARD_HF_REPO", model_repo)

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name in INCLUDE:
            src = ROOT / name
            if src.is_dir():
                shutil.copytree(src, tmp / name, ignore=SKIP)
            else:
                shutil.copy2(src, tmp / name)
        shutil.copy2(ROOT / "deploy" / "SPACE_README.md", tmp / "README.md")
        api.upload_folder(repo_id=space_id, repo_type="space", folder_path=tmp, commit_message="Deploy PhishGuard",
                          delete_patterns=["phishguard/**", "api/**", "web/src/**"])
    print(f"Uploaded. Build logs and app: https://huggingface.co/spaces/{space_id}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or "/" not in sys.argv[1] or "/" not in sys.argv[2]:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
