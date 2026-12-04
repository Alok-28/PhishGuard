"""Character-level CNN baseline (PyTorch).

Reads the raw URL as a sequence of characters, so it needs no hand-made features.
Non-ASCII characters (homoglyphs) all map to one UNK id.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

MAX_LEN = 200
PAD, UNK = 0, 1
VOCAB_SIZE = 2 + (127 - 32)  # pad, unk, printable ASCII


def encode(urls, max_len: int = MAX_LEN) -> np.ndarray:
    """uint8 matrix (n, max_len); vocab < 256 keeps a 200k-URL dataset under 40 MB."""
    out = np.zeros((len(urls), max_len), dtype=np.uint8)
    for i, url in enumerate(urls):
        for j, ch in enumerate(str(url).lower()[:max_len]):
            o = ord(ch)
            out[i, j] = o - 30 if 32 <= o < 127 else UNK
    return out


class CharCNN(nn.Module):
    def __init__(self, vocab_size=VOCAB_SIZE, emb_dim=32, filters=128, kernels=(3, 5, 7), dropout=0.3):
        super().__init__()
        self.config = dict(vocab_size=vocab_size, emb_dim=emb_dim, filters=filters, kernels=list(kernels), dropout=dropout)
        self.emb = nn.Embedding(vocab_size, emb_dim, padding_idx=PAD)
        self.convs = nn.ModuleList(nn.Conv1d(emb_dim, filters, k, padding=k // 2) for k in kernels)
        self.head = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(filters * len(kernels), 128),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(128, 1),
        )

    def forward(self, x):
        e = self.emb(x).transpose(1, 2)  # (B, emb, L)
        h = torch.cat([F.relu(conv(e)).amax(dim=2) for conv in self.convs], dim=1)
        return self.head(h).squeeze(1)  # logits


def default_device() -> torch.device:
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


@torch.no_grad()
def predict_proba(model: CharCNN, urls=None, encoded: np.ndarray | None = None, batch_size=2048, device=None) -> np.ndarray:
    device = device or next(model.parameters()).device
    x = encoded if encoded is not None else encode(urls)
    model.eval()
    probs = []
    for i in range(0, len(x), batch_size):
        xb = torch.from_numpy(x[i : i + batch_size]).long().to(device)
        probs.append(torch.sigmoid(model(xb).float()).cpu().numpy())
    return np.concatenate(probs) if probs else np.empty(0, dtype=np.float32)


def train_cnn(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    epochs: int = 6,
    batch_size: int = 512,
    lr: float = 2e-3,
    device=None,
    seed: int = 42,
    verbose: bool = True,
):
    """Train on pre-encoded uint8 arrays. Uses mixed precision on GPU (T4). Keeps the best-val-loss weights."""
    torch.manual_seed(seed)
    np.random.seed(seed)
    device = device or default_device()
    model = CharCNN().to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    steps = epochs * int(np.ceil(len(x_train) / batch_size))
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=lr, total_steps=steps)
    use_amp = device.type == "cuda"
    scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    # Balance classes in the loss (adversarial augmentation skews toward phishing).
    pos = float(y_train.mean())
    pos_weight = torch.tensor([(1 - pos) / max(pos, 1e-6)], device=device)

    x_t = torch.from_numpy(x_train)
    y_t = torch.from_numpy(y_train.astype(np.float32))
    history, best_loss, best_state = [], float("inf"), None
    for epoch in range(1, epochs + 1):
        model.train()
        t0, total = time.time(), 0.0
        perm = torch.randperm(len(x_t))
        for i in range(0, len(perm), batch_size):
            idx = perm[i : i + batch_size]
            xb = x_t[idx].long().to(device, non_blocking=True)
            yb = y_t[idx].to(device, non_blocking=True)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=use_amp):
                loss = F.binary_cross_entropy_with_logits(model(xb), yb, pos_weight=pos_weight)
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.step(opt)
            scaler.update()
            sched.step()
            total += loss.item() * len(idx)

        val_prob = predict_proba(model, encoded=x_val, device=device)
        eps = 1e-7
        val_loss = float(-np.mean(y_val * np.log(val_prob + eps) + (1 - y_val) * np.log(1 - val_prob + eps)))
        val_acc = float(((val_prob >= 0.5) == y_val).mean())
        history.append({"epoch": epoch, "train_loss": total / len(x_t), "val_loss": val_loss, "val_acc": val_acc})
        if verbose:
            print(f"epoch {epoch}/{epochs}  train_loss={total / len(x_t):.4f}  val_loss={val_loss:.4f}  val_acc={val_acc:.4f}  ({time.time() - t0:.0f}s)")
        if val_loss < best_loss:
            best_loss = val_loss
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    return model, history


def save_cnn(model: CharCNN, path: str | Path):
    path = Path(path)
    torch.save(model.state_dict(), path)
    path.with_suffix(".json").write_text(json.dumps({**model.config, "max_len": MAX_LEN}, indent=2))


def load_cnn(path: str | Path, device="cpu") -> CharCNN:
    path = Path(path)
    cfg = json.loads(path.with_suffix(".json").read_text())
    cfg.pop("max_len", None)
    model = CharCNN(**cfg)
    model.load_state_dict(torch.load(path, map_location=device, weights_only=True))
    return model.to(device).eval()
