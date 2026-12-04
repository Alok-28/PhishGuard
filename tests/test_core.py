import numpy as np
import pytest

from phishguard.adversarial import ATTACK_NAMES, generate_adversarial, perturb, typo
from phishguard.cnn import MAX_LEN, UNK, encode
from phishguard.confusables import skeleton
from phishguard.features import FEATURE_NAMES, extract_batch, extract_features, parse_url

PHISH = "http://secure-login-update.xyz/account/verify.php?id=8812"


def test_feature_vector_shape():
    X = extract_batch(["https://www.google.com", PHISH, "not a url at all", "http://[::1"])
    assert X.shape == (4, len(FEATURE_NAMES))
    assert np.isfinite(X).all()


@pytest.mark.parametrize(
    "url, flag",
    [
        ("http://pаypal.com/login", "homoglyph_brand"),
        ("http://xn--pypal-4ve.com/", "has_punycode"),
        ("http://paypa1-secure.com/", "typosquat_brand"),
        ("http://paypal-secure-login.com/", "brand_in_domain_combo"),
        ("http://paypal.com.evil.xyz/", "brand_in_subdomain_or_path"),
        ("http://192.168.10.4/admin", "has_ip_host"),
        ("http://user@evil.com/", "has_at_symbol"),
        ("https://bit.ly/abc", "is_shortener"),
    ],
)
def test_red_flags_fire(url, flag):
    assert extract_features(url)[flag] == 1


def test_real_brand_domain_is_clean():
    f = extract_features("https://www.paypal.com/signin")
    assert f["is_brand_domain"] == 1
    assert f["typosquat_brand"] == f["homoglyph_brand"] == f["brand_in_domain_combo"] == 0


def test_skeleton():
    assert skeleton("pаy-pa1") == "paypal"


@pytest.mark.parametrize("attack", ATTACK_NAMES)
def test_every_attack_changes_url(attack):
    assert perturb(PHISH, attack, seed=1) != PHISH


def test_attacks_are_deterministic():
    assert perturb(PHISH, "mixed", seed=5) == perturb(PHISH, "mixed", seed=5)


def test_typo_differs():
    import random

    rng = random.Random(0)
    assert all(typo("paypal", rng) != "paypal" for _ in range(200))


def test_generate_adversarial_round_robin():
    df = generate_adversarial([PHISH] * 18, seed=0)
    assert set(df.attack) == set(ATTACK_NAMES)
    assert (df.adversarial != df.original).all()


def test_encode():
    e = encode(["abc", "а" + "x" * 500])
    assert e.shape == (2, MAX_LEN) and e.dtype == np.uint8
    assert e[1, 0] == UNK and e[0, 3] == 0


@pytest.mark.parametrize("url", ["https://www.icicibank.com/personal", "https://accounts.google.com/signin", "https://github.com/Alok-28/repo"])
def test_official_brand_domains_not_flagged(url):
    f = extract_features(url)
    assert f["is_brand_domain"] == 1
    assert f["typosquat_brand"] == f["homoglyph_brand"] == f["brand_in_domain_combo"] == 0


def test_brand_on_wrong_tld_is_squat():
    assert extract_features("https://www.paypal.support/")["typosquat_brand"] == 1


def test_augment():
    from phishguard.augment import brand_urls, deep_links

    links = deep_links(["https://www.example.com", "https://www.shop.in"], 50, seed=1)
    assert len(links) == 50 and all(parse_url(u).registered_domain in {"example.com", "shop.in"} for u in links)
    assert all(extract_features(u)["is_brand_domain"] for u in brand_urls(3))
