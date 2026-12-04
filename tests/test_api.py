"""API tests. Skipped when no trained models are present (e.g. on CI)."""

from pathlib import Path

import pytest

MODELS = Path(__file__).resolve().parents[1] / "models"
pytestmark = pytest.mark.skipif(not list(MODELS.glob("rf_*.joblib")), reason="no trained models in models/")


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient

    from api.main import app

    with TestClient(app) as c:
        yield c


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


@pytest.mark.parametrize(
    "url, verdict",
    [
        ("https://www.pаypal.com/signin", "phishing"),
        ("http://paypal.com.secure-verify.xyz/login", "phishing"),
        ("https://accounts.google.com/signin", "legitimate"),
        ("https://en.wikipedia.org/wiki/Phishing", "legitimate"),
    ],
)
def test_predict(client, url, verdict):
    r = client.post("/api/predict", json={"url": url})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == verdict
    assert body["explanation"]["features"]


def test_validation(client):
    assert client.post("/api/predict", json={"url": ""}).status_code == 422
    assert client.post("/api/predict", json={"url": "x" * 3000}).status_code == 422
    assert client.post("/api/attack", json={"url": "http://a.com", "attacks": ["nope"]}).status_code == 422


def test_attack(client):
    r = client.post("/api/attack", json={"url": "http://secure-login-update.xyz/account/verify.php"})
    assert r.status_code == 200
    rows = r.json()["variants"]
    assert len(rows) == 10 and all("hardened" in row for row in rows)


def test_no_path_traversal(client):
    r = client.get("/..%2f..%2frequirements.txt")
    assert "scikit-learn" not in r.text
