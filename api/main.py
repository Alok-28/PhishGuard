"""PhishGuard REST API + web app host.

Local:   uvicorn api.main:app --reload --port 8000     (API docs at /docs)
Docker:  serves the built React app from web/dist at /, the API at /api.

Environment variables
  PHISHGUARD_MODEL_DIR   where the trained models live (default: models)
  PHISHGUARD_HF_REPO     Hugging Face model repo to download models from when the folder is empty
  PHISHGUARD_RATE_LIMIT  requests per minute per client IP on /api (default 60, 0 disables)
  PHISHGUARD_CORS        comma-separated allowed origins (default: Vite dev server + Streamlit)
  PHISHGUARD_CORS_REGEX  optional origin regex, e.g. https://phishguard.*\\.vercel\\.app for Vercel previews

`python -m api.main --fetch-models` downloads the models and exits (used at build time on Render).
"""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from phishguard import __version__
from phishguard.adversarial import ATTACK_NAMES
from phishguard.inference import Detector

ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = Path(os.getenv("PHISHGUARD_MODEL_DIR", ROOT / "models"))
HF_REPO = os.getenv("PHISHGUARD_HF_REPO", "")
RATE_LIMIT = int(os.getenv("PHISHGUARD_RATE_LIMIT", "60"))
WEB_DIST = ROOT / "web" / "dist"
state: dict = {}


def ensure_models() -> None:
    """Download the compact models (~200 MB) from the Hugging Face Hub if none are on disk yet."""
    if list(MODEL_DIR.glob("rf_*.npz")) or list(MODEL_DIR.glob("rf_*.joblib")) or not HF_REPO:
        return
    from huggingface_hub import snapshot_download

    print(f"Downloading models from huggingface.co/{HF_REPO} ...", flush=True)
    snapshot_download(repo_id=HF_REPO, local_dir=MODEL_DIR, allow_patterns=["*.npz", "metadata.json"])


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_models()
    state["detector"] = Detector(MODEL_DIR)
    yield
    state.clear()


app = FastAPI(title="PhishGuard API", version=__version__, lifespan=lifespan, docs_url="/docs", redoc_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("PHISHGUARD_CORS", "http://localhost:5173,http://localhost:8501").split(","),
    allow_origin_regex=os.getenv("PHISHGUARD_CORS_REGEX") or None,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------- rate limiting
_hits: dict[str, deque] = defaultdict(deque)


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if RATE_LIMIT and request.url.path.startswith("/api") and request.method == "POST":
        forwarded = request.headers.get("x-forwarded-for", "")
        ip = forwarded.split(",")[0].strip() or (request.client.host if request.client else "unknown")
        now, window = time.monotonic(), _hits[ip]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= RATE_LIMIT:
            return JSONResponse({"detail": "Too many requests. Please wait a minute."}, status_code=429)
        window.append(now)
        if len(_hits) > 10_000:  # keep memory bounded on a public deployment
            _hits.clear()
    return await call_next(request)


# ---------------------------------------------------------------- API
api = APIRouter(prefix="/api")
Variant = Literal["hardened", "baseline"]


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, examples=["http://paypa1-secure-login.com/verify/account"])
    variant: Variant = "hardened"
    top_k: int = Field(8, ge=1, le=31)


class BatchRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=500)
    variant: Variant = "hardened"


class AttackRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    attacks: list[str] | None = Field(None, description=f"Subset of {ATTACK_NAMES}; omit for all")
    seed: int = 7


def detector() -> Detector:
    return state["detector"]


@api.get("/health")
def health():
    return {"status": "ok", "version": __version__, "variants": detector().variants}


@api.get("/model-info")
def model_info():
    return detector().info()


@api.post("/predict")
def predict(req: PredictRequest):
    return detector().predict(req.url.strip(), variant=req.variant, top_k=req.top_k)


@api.post("/predict/batch")
def predict_batch(req: BatchRequest):
    urls = [u.strip() for u in req.urls if u.strip()]
    if not urls:
        raise HTTPException(422, "No URLs given")
    if any(len(u) > 2048 for u in urls):
        raise HTTPException(422, "URLs longer than 2048 characters are not accepted")
    return {"results": detector().predict_batch(urls, variant=req.variant)}


@api.post("/attack")
def attack(req: AttackRequest):
    unknown = set(req.attacks or []) - set(ATTACK_NAMES)
    if unknown:
        raise HTTPException(422, f"Unknown attacks: {sorted(unknown)}. Valid: {ATTACK_NAMES}")
    return {"original": req.url, "threshold": detector().threshold, "variants": detector().attack(req.url.strip(), req.attacks, req.seed)}


app.include_router(api)

# ---------------------------------------------------------------- web app (production build)
if WEB_DIST.exists():
    app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        file = (WEB_DIST / path).resolve()
        if path and file.is_file() and WEB_DIST.resolve() in file.parents:
            return FileResponse(file)
        return FileResponse(WEB_DIST / "index.html")


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--fetch-models"]:
        ensure_models()
        print("models:", sorted(p.name for p in MODEL_DIR.glob("*")))
