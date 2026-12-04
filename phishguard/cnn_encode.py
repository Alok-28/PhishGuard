"""Character encoding for the char-CNN. Kept free of PyTorch so the lightweight runtime can use it."""

from __future__ import annotations

import numpy as np

MAX_LEN = 200
PAD, UNK = 0, 1
VOCAB_SIZE = 2 + (127 - 32)  # pad, unk, printable ASCII


def encode(urls, max_len: int = MAX_LEN) -> np.ndarray:
    """uint8 matrix (n, max_len); vocab < 256 keeps a 200k-URL dataset under 40 MB.
    Non-ASCII characters (homoglyphs) all map to one UNK id."""
    out = np.zeros((len(urls), max_len), dtype=np.uint8)
    for i, url in enumerate(urls):
        for j, ch in enumerate(str(url).lower()[:max_len]):
            o = ord(ch)
            out[i, j] = o - 30 if 32 <= o < 127 else UNK
    return out
