"""Lexical URL feature extraction.

Every feature is computed from the URL string alone (no DNS, WHOIS or page fetch), so a
verdict is instant and works on URLs that are already offline.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlsplit

import numpy as np
import tldextract
from rapidfuzz import process
from rapidfuzz.distance import Levenshtein

from .confusables import skeleton

# Offline: use the public-suffix snapshot bundled with tldextract, never hit the network.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

BRANDS = [
    "google", "gmail", "youtube", "facebook", "instagram", "whatsapp", "microsoft", "outlook",
    "office365", "apple", "icloud", "amazon", "netflix", "paypal", "linkedin", "twitter",
    "yahoo", "dropbox", "adobe", "docusign", "github", "spotify", "airbnb", "ebay", "alibaba",
    "steam", "coinbase", "binance", "metamask", "chase", "wellsfargo", "bankofamerica",
    "citibank", "hsbc", "sbi", "icici", "hdfc", "dhl", "fedex", "usps", "irs",
]
_BRAND_SET = set(BRANDS)
_LONG_BRANDS = [b for b in BRANDS if len(b) >= 5]

# Registered domains each brand really owns. A brand name on any other domain is a squat.
OFFICIAL_DOMAINS: dict[str, list[str]] = {
    "google": ["google.com", "google.co.in", "googleusercontent.com"], "gmail": ["gmail.com"],
    "youtube": ["youtube.com", "youtu.be"], "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"], "whatsapp": ["whatsapp.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com"], "outlook": ["outlook.com"],
    "office365": ["office.com", "office365.com"], "apple": ["apple.com"], "icloud": ["icloud.com"],
    "amazon": ["amazon.com", "amazon.in"], "netflix": ["netflix.com"], "paypal": ["paypal.com"],
    "linkedin": ["linkedin.com"], "twitter": ["twitter.com", "x.com"], "yahoo": ["yahoo.com"],
    "dropbox": ["dropbox.com"], "adobe": ["adobe.com"], "docusign": ["docusign.com", "docusign.net"],
    "github": ["github.com"], "spotify": ["spotify.com"], "airbnb": ["airbnb.com"], "ebay": ["ebay.com"],
    "alibaba": ["alibaba.com"], "steam": ["steampowered.com", "steamcommunity.com"],
    "coinbase": ["coinbase.com"], "binance": ["binance.com"], "metamask": ["metamask.io"],
    "chase": ["chase.com"], "wellsfargo": ["wellsfargo.com"], "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citi.com", "citibank.com"], "hsbc": ["hsbc.com", "hsbc.co.in"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"], "icici": ["icicibank.com"], "hdfc": ["hdfcbank.com"],
    "dhl": ["dhl.com"], "fedex": ["fedex.com"], "usps": ["usps.com"], "irs": ["irs.gov"],
}
_OFFICIAL = {d for ds in OFFICIAL_DOMAINS.values() for d in ds}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "click", "link", "buzz",
    "rest", "fit", "country", "stream", "download", "zip", "review", "icu", "cyou", "shop",
    "online", "site", "website", "support", "live", "monster", "cam", "sbs", "cfd",
}

KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verification", "account", "update",
    "secure", "security", "banking", "confirm", "password", "webscr", "wallet", "suspend",
    "unlock", "billing", "invoice", "authenticate", "recover", "validate", "credential",
]

SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "v.gd",
}

_SPECIAL = set("@~%=&!*,;$+")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_NUMERIC_HOST_RE = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$")
_TOKEN_RE = re.compile(r"[^0-9a-zA-ZÀ-￿]+")

FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "digit_ratio",
    "letter_ratio",
    "num_special_chars",
    "has_at_symbol",
    "has_ip_host",
    "uses_https",
    "num_subdomains",
    "hostname_digits",
    "suspicious_tld",
    "url_entropy",
    "num_suspicious_keywords",
    "non_ascii_chars",
    "has_punycode",
    "is_shortener",
    "has_port",
    "double_slash_redirect",
    "longest_token",
    "is_brand_domain",
    "brand_edit_distance",
    "typosquat_brand",
    "homoglyph_brand",
    "brand_in_domain_combo",
    "brand_in_subdomain_or_path",
]


@dataclass
class ParsedURL:
    raw: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    subdomain: str
    domain: str
    suffix: str

    @property
    def registered_domain(self) -> str:
        return f"{self.domain}.{self.suffix}" if self.suffix else self.domain


def parse_url(url: str) -> ParsedURL:
    raw = str(url).strip()
    to_parse = raw if _SCHEME_RE.match(raw) else "http://" + raw
    try:
        parts = urlsplit(to_parse)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        path, query = parts.path, parts.query
        try:
            port = parts.port
        except ValueError:
            port = -1  # malformed port is itself suspicious
    except ValueError:  # e.g. broken IPv6 brackets
        scheme, rest = to_parse.split("://", 1)
        host, _, tail = rest.partition("/")
        path, _, query = ("/" + tail).partition("?")
        port = None
    ext = _EXTRACT(host)
    return ParsedURL(raw, scheme, host, port, path, query, ext.subdomain, ext.domain.lower(), ext.suffix.lower())


def _decode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            return label
    return label


def _is_ip(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(_NUMERIC_HOST_RE.match(host))


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def brand_signals(domain_label: str, registered_domain: str = "") -> dict:
    """Compare the registered-domain label (e.g. 'paypa1' in paypa1.com) against known brands."""
    label = _decode_label(domain_label)
    skel = skeleton(label)
    is_brand = registered_domain in _OFFICIAL
    # Compare the whole label and each hyphen-separated token ('paypa1' in 'paypa1-secure').
    nearest, dist, near_tok = None, 10, label
    for tok in {label, *label.split("-")}:
        if len(tok) < 3:
            continue
        match = process.extractOne(tok, BRANDS, scorer=Levenshtein.distance, score_cutoff=10)
        if match and match[1] < dist:
            nearest, dist, near_tok = match[0], int(match[1]), tok
    # Short brands only tolerate one edit, otherwise ordinary words collide with them.
    max_dist = 1 if nearest is not None and len(nearest) <= 5 else 2
    # dist 0 on a non-official domain = right name, wrong TLD (paypal.xyz)
    typosquat = (not is_brand) and len(near_tok) >= 3 and (dist == 0 or (len(near_tok) >= 4 and dist <= max_dist))
    homoglyph = (not is_brand) and skel in _BRAND_SET and skel != label
    tokens = [t for t in re.split(r"[-\d]+", skel) if t]
    combo_brand = None
    if not is_brand and not homoglyph and label not in _BRAND_SET:
        for b in _LONG_BRANDS:
            if b in skel and skel != b:
                combo_brand = b
                break
        if combo_brand is None:
            combo_brand = next((t for t in tokens if t in _BRAND_SET and t != skel), None)
    return {
        "label": label,
        "is_brand": is_brand,
        "nearest_brand": (skel if homoglyph else nearest),
        "distance": dist,
        "typosquat": typosquat,
        "homoglyph": homoglyph,
        "combo_brand": combo_brand,
    }


def extract_features(url: str, return_meta: bool = False):
    p = parse_url(url)
    raw = p.raw
    lower = raw.lower()
    n = max(len(raw), 1)
    brand = brand_signals(p.domain, p.registered_domain)

    rest = (p.subdomain + "/" + p.path + "?" + p.query).lower()
    brand_elsewhere = None
    if not brand["is_brand"]:
        brand_elsewhere = next((b for b in _LONG_BRANDS if b in rest), None)

    after_scheme = lower.split("://", 1)[1] if "://" in lower else lower

    feats = {
        "url_length": len(raw),
        "hostname_length": len(p.host),
        "path_length": len(p.path),
        "query_length": len(p.query),
        "num_dots": raw.count("."),
        "num_hyphens": raw.count("-"),
        "num_underscores": raw.count("_"),
        "num_slashes": raw.count("/"),
        "digit_ratio": sum(ch.isdigit() for ch in raw) / n,
        "letter_ratio": sum(ch.isalpha() for ch in raw) / n,
        "num_special_chars": sum(ch in _SPECIAL for ch in raw),
        "has_at_symbol": int("@" in raw),
        "has_ip_host": int(_is_ip(p.host)),
        "uses_https": int(p.scheme == "https"),
        "num_subdomains": len([s for s in p.subdomain.split(".") if s]),
        "hostname_digits": sum(ch.isdigit() for ch in p.host),
        "suspicious_tld": int(p.suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "url_entropy": _entropy(lower),
        "num_suspicious_keywords": sum(lower.count(k) for k in KEYWORDS),
        "non_ascii_chars": sum(ord(ch) > 127 for ch in raw),
        "has_punycode": int("xn--" in p.host),
        "is_shortener": int(p.registered_domain in SHORTENERS),
        "has_port": int(p.port is not None),
        "double_slash_redirect": int("//" in after_scheme),
        "longest_token": max((len(t) for t in _TOKEN_RE.split(raw)), default=0),
        "is_brand_domain": int(brand["is_brand"]),
        "brand_edit_distance": brand["distance"],
        "typosquat_brand": int(brand["typosquat"]),
        "homoglyph_brand": int(brand["homoglyph"]),
        "brand_in_domain_combo": int(brand["combo_brand"] is not None),
        "brand_in_subdomain_or_path": int(brand_elsewhere is not None),
    }
    if return_meta:
        meta = {"parsed": p, "brand": brand, "brand_elsewhere": brand_elsewhere}
        return feats, meta
    return feats


def features_to_array(feats: dict) -> np.ndarray:
    return np.array([feats[name] for name in FEATURE_NAMES], dtype=np.float32)


def extract_batch(urls, n_jobs: int = 1, show_progress: bool = False) -> np.ndarray:
    """Feature matrix of shape (len(urls), len(FEATURE_NAMES))."""
    urls = list(urls)
    if n_jobs == 1:
        it = urls
        if show_progress:
            from tqdm.auto import tqdm
            it = tqdm(urls, desc="features")
        return np.stack([features_to_array(extract_features(u)) for u in it]) if urls else np.empty((0, len(FEATURE_NAMES)), np.float32)
    from joblib import Parallel, delayed

    chunks = [urls[i : i + 5000] for i in range(0, len(urls), 5000)]
    parts = Parallel(n_jobs=n_jobs)(delayed(extract_batch)(c) for c in chunks)
    return np.vstack(parts)
