"""Dataset loading.

Default: PhiUSIIL Phishing URL Dataset (UCI #967, CC BY 4.0), about 235k URLs,
plus a sample of the Hugging Face ealvaradob/phishing-dataset URL set (see load_hf_urls).
PhiUSIIL uses label 1 = legitimate and 0 = phishing; it is flipped here so that
is_phishing = 1 everywhere in PhishGuard.
"""

from __future__ import annotations

import io
import urllib.request
import zipfile
import zlib
from pathlib import Path

import pandas as pd

PHIUSIIL_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"


def download_phiusiil(data_dir: str | Path = "data") -> Path:
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    existing = list(data_dir.glob("PhiUSIIL*.csv"))
    if existing:
        return existing[0]
    print(f"Downloading {PHIUSIIL_URL} ...")
    with urllib.request.urlopen(PHIUSIIL_URL, timeout=120) as resp:
        blob = resp.read()
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        name = next(n for n in zf.namelist() if n.lower().endswith(".csv"))
        target = data_dir / Path(name).name
        target.write_bytes(zf.read(name))
    return target


def load_phiusiil(data_dir: str | Path = "data") -> pd.DataFrame:
    df = pd.read_csv(download_phiusiil(data_dir), usecols=["URL", "label"])
    df = pd.DataFrame({"url": df["URL"].astype(str).str.strip(), "is_phishing": 1 - df["label"].astype(int)})
    return _clean(df)


HF_URLS = "https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/urls.json"


def add_scheme(url: str) -> str:
    """Give scheme-less URLs a scheme (https 80% / http 20%, fixed per URL), identically for
    both classes, so 'has a scheme' cannot become a shortcut for the label."""
    if "://" in url[:12]:
        return url
    return ("https://" if zlib.crc32(url.encode("utf-8", "ignore")) % 5 else "http://") + url


def load_hf_urls(data_dir: str | Path = "data", sample: int | None = None, seed: int = 42) -> pd.DataFrame:
    """ealvaradob/phishing-dataset urls.json (~835k URLs, label 1 = phishing). Its legitimate URLs are
    real deep links (wikipedia articles, news stories, forum threads), which PhiUSIIL lacks."""
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / "hf_urls.json"
    if not path.exists():
        print(f"Downloading {HF_URLS} ...")
        urllib.request.urlretrieve(HF_URLS, path)
    df = pd.read_json(path)
    df = pd.DataFrame({"url": df["text"].astype(str).str.strip().map(add_scheme), "is_phishing": df["label"].astype(int)})
    df = _clean(df)
    if sample and sample < len(df):
        df = df.sample(sample, random_state=seed).reset_index(drop=True)
    return df


def load_csv(path: str | Path, url_col: str = "url", label_col: str = "is_phishing", phishing_value=1) -> pd.DataFrame:
    """Load your own CSV. `phishing_value` is whatever the label column uses for phishing (1, 'bad', 'phishing', ...)."""
    df = pd.read_csv(path)
    df = pd.DataFrame({"url": df[url_col].astype(str).str.strip(), "is_phishing": (df[label_col] == phishing_value).astype(int)})
    return _clean(df)


def _clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df[df["url"].str.len() > 0]
    # A URL that appears with both labels is noise; drop it rather than guess.
    conflicted = df.groupby("url")["is_phishing"].nunique()
    df = df[~df["url"].isin(conflicted[conflicted > 1].index)]
    return df.drop_duplicates("url").reset_index(drop=True)
