"""Adversarial URL generator.

Takes phishing URLs and rewrites them the way a real attacker would to slip past a
lexical detector: homoglyph domains, typosquats, combosquats, brand-in-subdomain,
keyword obfuscation, path shortening and HTTPS upgrades. Every output is still a
phishing URL, so a robust detector should keep flagging it.
"""

from __future__ import annotations

import random
import re

from .confusables import HOMOGLYPHS, LEET
from .features import _OFFICIAL, BRANDS, parse_url

ATTACK_TLDS = ["com", "net", "org", "co", "info", "online", "site", "app", "io", "support", "help"]
COMBO_WORDS = ["secure", "login", "verify", "account", "support", "update", "auth", "service", "help", "id"]
KEYWORD_SWAPS = {
    "login": ["auth", "portal", "l0gin", "log1n"],
    "log-in": ["auth", "portal"],
    "signin": ["portal", "s1gnin", "session"],
    "sign-in": ["portal", "session"],
    "verify": ["check", "ver1fy", "review"],
    "verification": ["review", "check"],
    "account": ["profile", "acc0unt", "member"],
    "update": ["refresh", "upd4te", "renew"],
    "secure": ["safe", "s3cure", "trusted"],
    "security": ["safety", "trust"],
    "banking": ["finance", "bnk"],
    "confirm": ["approve", "c0nfirm"],
    "password": ["passcode", "pwd"],
    "webscr": ["web", "cmd"],
    "wallet": ["vault", "purse"],
    "billing": ["payments", "b1lling"],
}
_KW_RE = re.compile("|".join(sorted(map(re.escape, KEYWORD_SWAPS), key=len, reverse=True)), re.IGNORECASE)


def _build(scheme: str, host: str, path: str, query: str) -> str:
    url = f"{scheme}://{host}{path}"
    return f"{url}?{query}" if query else url


def _parts(url: str):
    p = parse_url(url)
    return p, (p.scheme or "http"), p.host, p.path, p.query


def _disguise(scheme, host, path, query, rng, p=0.7):
    """With probability p, dress the URL like a typical legitimate homepage: HTTPS, 'www.',
    and little or no path. Attackers do this because short HTTPS URLs look trustworthy."""
    if rng.random() >= p:
        return _build(scheme, host, path, query)
    if not host.startswith("www.") and host.count(".") == 1:
        host = "www." + host
    segs = [s for s in path.split("/") if s]
    path = "/" + segs[0][:12] if segs and rng.random() < 0.3 else ""
    return _build("https", host, path, "")


def _homoglyph_word(word: str, rng: random.Random, max_subs: int = 2) -> str:
    idx = [i for i, ch in enumerate(word) if ch in HOMOGLYPHS]
    if not idx:
        return word
    chars = list(word)
    for i in rng.sample(idx, k=min(len(idx), rng.randint(1, max_subs))):
        chars[i] = rng.choice(HOMOGLYPHS[chars[i]])
    return "".join(chars)


def typo(word: str, rng: random.Random) -> str:
    """One realistic typo of `word` that is guaranteed to differ from it."""
    for _ in range(20):
        op = rng.choice(["omit", "swap", "dup", "leet", "hyphen", "vowel"])
        i = rng.randrange(len(word))
        if op == "omit" and len(word) > 3:
            out = word[:i] + word[i + 1 :]
        elif op == "swap" and i < len(word) - 1:
            out = word[:i] + word[i + 1] + word[i] + word[i + 2 :]
        elif op == "dup":
            out = word[:i] + word[i] + word[i:]
        elif op == "leet":
            cand = [j for j, ch in enumerate(word) if ch in LEET]
            if not cand:
                continue
            j = rng.choice(cand)
            out = word[:j] + LEET[word[j]] + word[j + 1 :]
        elif op == "hyphen" and 0 < i < len(word):
            out = word[:i] + "-" + word[i:]
        elif op == "vowel" and word[i] in "aeiou":
            out = word[:i] + rng.choice([v for v in "aeiou" if v != word[i]]) + word[i + 1 :]
        else:
            continue
        if out != word:
            return out
    return word + "s"


# --------------------------------------------------------------------------- attacks
# Each attack: (url, rng, brands) -> url


def attack_homoglyph(url, rng, brands):
    """Swap letters in the attacker's own domain for Unicode look-alikes."""
    p, scheme, host, path, query = _parts(url)
    if not p.domain:
        return url
    new_domain = _homoglyph_word(p.domain, rng)
    new_host = host.replace(p.domain, new_domain, 1) if p.domain in host else host
    return _disguise(scheme, new_host, path, query, rng)


def attack_homoglyph_brand(url, rng, brands):
    """Host the page on a brand name spelled with look-alike characters (pаypal.com)."""
    _, scheme, _, path, query = _parts(url)
    brand = rng.choice(brands)
    return _disguise(scheme, f"{_homoglyph_word(brand, rng)}.{rng.choice(ATTACK_TLDS)}", path, query, rng)


def attack_typosquat(url, rng, brands):
    """Host the page on a misspelled brand domain (paypa1.com, gooogle.net) or the exact
    brand name on a TLD the brand does not own (paypal.support)."""
    _, scheme, _, path, query = _parts(url)
    brand = rng.choice(brands)
    if rng.random() < 0.2:
        host = f"{brand}.{rng.choice([t for t in ATTACK_TLDS if f'{brand}.{t}' not in _OFFICIAL])}"
    else:
        host = f"{typo(brand, rng)}.{rng.choice(ATTACK_TLDS)}"
    return _disguise(scheme, host, path, query, rng)


def attack_combosquat(url, rng, brands):
    """Brand plus a trust word in the domain (paypal-secure-login.com)."""
    _, scheme, _, path, query = _parts(url)
    words = rng.sample(COMBO_WORDS, k=rng.randint(1, 2))
    brand = rng.choice(brands)
    label = "-".join([brand, *words]) if rng.random() < 0.7 else "-".join([*words, brand])
    return _disguise(scheme, f"{label}.{rng.choice(ATTACK_TLDS)}", path, query, rng)


def attack_subdomain_brand(url, rng, brands):
    """Put the brand's real domain in the subdomain (paypal.com.evil.net)."""
    p, scheme, host, path, query = _parts(url)
    base = p.registered_domain or host or "example.net"
    return _disguise(scheme, f"{rng.choice(brands)}.com.{base}", path, query, rng)


def attack_keyword_obfuscation(url, rng, brands):
    """Rewrite tell-tale words (login, verify, account) into synonyms or leetspeak."""
    def swap(m):
        return rng.choice(KEYWORD_SWAPS[m.group(0).lower()])
    p, scheme, host, path, query = _parts(url)
    return _build(scheme, host, _KW_RE.sub(swap, path), _KW_RE.sub(swap, query))


def attack_path_shortening(url, rng, brands):
    """Drop the query string and trim the path so length features look benign."""
    _, scheme, host, path, _ = _parts(url)
    segs = [s for s in path.split("/") if s]
    new_path = "/" + segs[0][:12] if segs and rng.random() < 0.6 else "/"
    return _build(scheme, host, new_path, "")


def attack_benign_mimicry(url, rng, brands):
    """Keep the attacker's domain but make the URL look like a plain homepage (https://www.evil.com)."""
    _, scheme, host, path, query = _parts(url)
    return _disguise(scheme, host, path, query, rng, p=1.0)


def attack_https_upgrade(url, rng, brands):
    """Serve over HTTPS (free certificates make this trivial for attackers)."""
    _, _, host, path, query = _parts(url)
    return _build("https", host, path, query)


ATTACKS = {
    "homoglyph": attack_homoglyph,
    "homoglyph_brand": attack_homoglyph_brand,
    "typosquat": attack_typosquat,
    "combosquat": attack_combosquat,
    "subdomain_brand": attack_subdomain_brand,
    "keyword_obfuscation": attack_keyword_obfuscation,
    "path_shortening": attack_path_shortening,
    "https_upgrade": attack_https_upgrade,
    "benign_mimicry": attack_benign_mimicry,
}
_EVASION = ["keyword_obfuscation", "path_shortening", "https_upgrade", "benign_mimicry"]
_DOMAIN = ["homoglyph", "homoglyph_brand", "typosquat", "combosquat", "subdomain_brand"]


def attack_mixed(url, rng, brands):
    """A domain attack followed by one or two evasion attacks, the way a careful attacker chains them."""
    url = ATTACKS[rng.choice(_DOMAIN)](url, rng, brands)
    for name in rng.sample(_EVASION, k=rng.randint(1, 2)):
        url = ATTACKS[name](url, rng, brands)
    return url


ATTACKS["mixed"] = attack_mixed
ATTACK_NAMES = list(ATTACKS)


def perturb(url: str, attack: str, seed: int | None = None, brands: list[str] | None = None) -> str:
    rng = random.Random(seed)
    return ATTACKS[attack](url, rng, brands or BRANDS)


def generate_adversarial(
    urls,
    attacks: list[str] | None = None,
    variants_per_url: int = 1,
    brands: list[str] | None = None,
    seed: int = 0,
):
    """Return a DataFrame [original, adversarial, attack]; attacks are assigned round-robin
    so every attack type gets an equal share. Unchanged outputs are dropped."""
    rng = random.Random(seed)
    attacks = attacks or ATTACK_NAMES
    brands = brands or BRANDS
    rows, k = [], 0
    for url in urls:
        for _ in range(variants_per_url):
            name = attacks[k % len(attacks)]
            k += 1
            try:
                adv = ATTACKS[name](url, rng, brands)
            except Exception:
                continue
            if adv != url:
                rows.append((url, adv, name))
    import pandas as pd  # training-time only; keeps the serving runtime light

    return pd.DataFrame(rows, columns=["original", "adversarial", "attack"])
