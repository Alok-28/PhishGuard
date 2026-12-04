"""PhishGuard dashboard.

Run:  streamlit run dashboard/app.py
Talks to the FastAPI service (default http://localhost:8000); if the API is down it
loads the models in-process instead, so the dashboard also works on its own.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import requests
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishguard.adversarial import ATTACK_NAMES  # noqa: E402

# Palette (validated categorical slots + reserved status colours).
BLUE, ORANGE = "#257de0", "#f47230"        # series 1 / series 2
GOOD, CRITICAL = "#0aac23", "#dc3c3d"      # status: never reused as series colours
GRID, TEXT_2 = "rgba(128,128,128,0.18)", "#666666"
VARIANT_COLOR = {"baseline": BLUE, "hardened": ORANGE}

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="wide")


# --------------------------------------------------------------------------- backend
class Backend:
    def __init__(self, api_url: str):
        self.api_url = api_url.rstrip("/")
        self.local = None
        try:
            requests.get(f"{self.api_url}/api/health", timeout=2).raise_for_status()
            self.mode = "api"
        except requests.RequestException:
            self.mode = "local"
            self.local = _local_detector()

    def _post(self, path, payload):
        r = requests.post(f"{self.api_url}{path}", json=payload, timeout=60)
        r.raise_for_status()
        return r.json()

    def predict(self, url, variant):
        if self.mode == "api":
            return self._post("/api/predict", {"url": url, "variant": variant, "top_k": 10})
        return self.local.predict(url, variant=variant, top_k=10)

    def batch(self, urls, variant):
        if self.mode == "api":
            return self._post("/api/predict/batch", {"urls": urls, "variant": variant})["results"]
        return self.local.predict_batch(urls, variant=variant)

    def attack(self, url, attacks, seed):
        if self.mode == "api":
            return self._post("/api/attack", {"url": url, "attacks": attacks, "seed": seed})["variants"]
        return self.local.attack(url, attacks, seed)

    def info(self):
        if self.mode == "api":
            r = requests.get(f"{self.api_url}/api/model-info", timeout=10)
            r.raise_for_status()
            return r.json()
        return self.local.info()


@st.cache_resource
def _local_detector():
    from phishguard.inference import Detector

    return Detector(os.getenv("PHISHGUARD_MODEL_DIR", str(ROOT / "models")))


def _layout(fig, height=320, **kw):
    fig.update_layout(
        height=height,
        margin=dict(l=10, r=10, t=30, b=10),
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(size=13),
        **kw,
    )
    fig.update_xaxes(gridcolor=GRID, zeroline=False)
    fig.update_yaxes(gridcolor=GRID, zeroline=False)
    return fig


def verdict_banner(res):
    prob = res["probability"]
    if res["verdict"] == "phishing":
        color, icon, label = CRITICAL, "⛔", "PHISHING"
    else:
        color, icon, label = GOOD, "✅", "LEGITIMATE"
    st.markdown(
        f"""<div style="border-left:6px solid {color};padding:14px 18px;border-radius:6px;
        background:rgba(128,128,128,0.08)">
        <div style="font-size:1.6rem;font-weight:700">{icon} {label}</div>
        <div style="color:{TEXT_2}">P(phishing) = <b>{prob:.1%}</b> · threshold {res['threshold']:.2f} ·
        model: {res['model_variant']}</div></div>""",
        unsafe_allow_html=True,
    )


def contribution_chart(expl):
    rows = list(reversed(expl["features"]))
    fig = go.Figure(
        go.Bar(
            x=[r["contribution"] for r in rows],
            y=[f"{r['feature']} = {r['value']:g}" for r in rows],
            orientation="h",
            marker=dict(color=[ORANGE if r["contribution"] > 0 else BLUE for r in rows], cornerradius=4),
            hovertemplate="%{y}<br>shifts P(phishing) by %{x:+.3f}<extra></extra>",
        )
    )
    fig.add_vline(x=0, line_color=TEXT_2, line_width=1)
    return _layout(fig, height=40 + 34 * len(rows), xaxis_title="← towards legitimate · towards phishing →")


# --------------------------------------------------------------------------- UI
with st.sidebar:
    st.title("🛡️ PhishGuard")
    api_url = st.text_input("API URL", os.getenv("PHISHGUARD_API", "http://localhost:8000"))
    try:
        backend = Backend(api_url)
    except FileNotFoundError as e:
        st.error(str(e))
        st.stop()
    st.caption("Connected to API" if backend.mode == "api" else "API unreachable: running models in-process")
    info = backend.info()
    variant = st.radio("Model", info["variants"], help="hardened = retrained on adversarial URLs")
    if info.get("sklearn_mismatch"):
        st.warning(f"Models were trained with scikit-learn {info['sklearn_trained']} but {info['sklearn_runtime']} is installed. Install the matching version.")

tab_scan, tab_batch, tab_lab, tab_report = st.tabs(["Scan URL", "Batch scan", "Adversarial lab", "Model report"])

with tab_scan:
    url = st.text_input("URL to check", placeholder="https://example.com/login")
    if st.button("Scan", type="primary") and url.strip():
        res = backend.predict(url.strip(), variant)
        verdict_banner(res)
        c1, c2, c3 = st.columns(3)
        c1.metric("Ensemble", f"{res['probability']:.1%}")
        c2.metric("Random Forest", f"{res['scores']['random_forest']:.1%}")
        cnn = res["scores"]["char_cnn"]
        c3.metric("Char-CNN", "not loaded" if cnn is None else f"{cnn:.1%}")

        left, right = st.columns([3, 2])
        with left:
            st.subheader("Why: feature contributions (Random Forest)")
            if res["explanation"]["features"]:
                st.plotly_chart(contribution_chart(res["explanation"]), width="stretch")
                st.caption(f"Starts from the training base rate {res['explanation']['base_rate']:.1%}; each bar is how much that feature moved P(phishing).")
        with right:
            st.subheader("Red flags")
            if res["signals"]:
                for s in res["signals"]:
                    st.markdown(f"- {s}")
            else:
                st.markdown("None of the rule-based red flags fired.")
        with st.expander("All extracted features"):
            st.dataframe(pd.DataFrame(res["features"].items(), columns=["feature", "value"]), hide_index=True, width="stretch")

with tab_batch:
    st.write("Paste one URL per line, or upload a CSV with a `url` column.")
    text = st.text_area("URLs", height=150)
    upload = st.file_uploader("CSV", type="csv")
    if st.button("Scan all", type="primary"):
        urls = [u.strip() for u in text.splitlines() if u.strip()]
        if upload is not None:
            urls += pd.read_csv(upload)["url"].dropna().astype(str).tolist()
        urls = urls[:1000]
        if urls:
            df = pd.DataFrame(backend.batch(urls, variant))
            n_bad = int((df["verdict"] == "phishing").sum())
            st.metric("Flagged as phishing", f"{n_bad} / {len(df)}")
            st.dataframe(
                df.sort_values("probability", ascending=False),
                hide_index=True,
                width="stretch",
                column_config={"probability": st.column_config.ProgressColumn("P(phishing)", min_value=0, max_value=1, format="%.2f")},
            )
            st.download_button("Download results CSV", df.to_csv(index=False), "phishguard_results.csv")

with tab_lab:
    st.write(
        "Rewrite a phishing URL with each evasion technique and see which model still catches it. "
        "Compare **baseline** (trained on clean data) against **hardened** (retrained on adversarial examples)."
    )
    seed_url = st.text_input("Phishing URL to attack", "http://secure-login-update.xyz/account/verify.php?id=8812")
    chosen = st.multiselect("Attacks", ATTACK_NAMES, default=ATTACK_NAMES)
    seed = st.number_input("Random seed", 0, 10_000, 7)
    if st.button("Run attacks", type="primary") and seed_url.strip():
        rows = backend.attack(seed_url.strip(), chosen, int(seed))
        df = pd.DataFrame(rows)
        thr = info["threshold"]
        fig = go.Figure()
        for v in info["variants"]:
            fig.add_bar(name=v, x=df["attack"], y=df[v], marker=dict(color=VARIANT_COLOR[v], cornerradius=4),
                        hovertemplate=f"{v}<br>%{{x}}: %{{y:.1%}}<extra></extra>")
        fig.add_hline(y=thr, line_dash="dash", line_color=TEXT_2, annotation_text=f"threshold {thr:.2f}", annotation_position="top left")
        _layout(fig, height=380, barmode="group", bargap=0.25, bargroupgap=0.08, yaxis=dict(range=[0, 1], tickformat=".0%", title="P(phishing)"),
                legend=dict(orientation="h", y=1.12))
        st.plotly_chart(fig, width="stretch")
        for v in info["variants"]:
            df[f"{v} caught"] = df[v].map(lambda p: "✅ caught" if p >= thr else "❌ evaded")
        st.dataframe(df, hide_index=True, width="stretch")

with tab_report:
    m = info.get("metrics") or {}
    if not m:
        st.info("No metrics in models/metadata.json yet. They are written by the Colab notebook.")
    else:
        st.caption(f"Dataset: {info.get('dataset')} · trained {info.get('trained_at')}")
        st.subheader("Clean test set")
        clean = pd.DataFrame(m["clean"]).T[["accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate"]]
        st.dataframe(clean.style.format("{:.4f}"), width="stretch")

        st.subheader("Adversarial test set: share of attacked phishing URLs still detected")
        adv = m["adversarial"]
        overall = pd.DataFrame({k: {"overall": v["overall"]} for k, v in adv.items()}).T
        st.dataframe(overall.style.format("{:.1%}"), width="stretch")
        fig = go.Figure()
        for v in ("baseline", "hardened"):
            key = f"ensemble_{v}" if f"ensemble_{v}" in adv else f"rf_{v}"
            if key in adv:
                per = adv[key]["per_attack"]
                fig.add_bar(name=f"{v} ({key.split('_')[0]})", x=list(per), y=list(per.values()),
                            marker=dict(color=VARIANT_COLOR[v], cornerradius=4), hovertemplate="%{x}: %{y:.1%}<extra></extra>")
        _layout(fig, height=380, barmode="group", bargap=0.25, bargroupgap=0.08, yaxis=dict(range=[0, 1], tickformat=".0%", title="detection rate"),
                legend=dict(orientation="h", y=1.12))
        st.plotly_chart(fig, width="stretch")

    for img in sorted((ROOT / "reports").glob("*.png")):
        st.image(str(img), caption=img.stem.replace("_", " "))
