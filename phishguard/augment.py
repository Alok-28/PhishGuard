"""Benign URL augmentation.

PhiUSIIL's legitimate URLs are almost all bare homepages (https://www.site.com), while its
phishing URLs usually carry paths. A model trained on it alone learns "has a path = phishing"
and flags github.com/user/repo. This module adds legitimate URLs that look like real browsing:
deep links on the same legitimate hosts, plus brands' own sites (including their real login
pages, so 'signin' on accounts.google.com is not treated as phishing).
"""

from __future__ import annotations

import random

from .features import OFFICIAL_DOMAINS, parse_url

WORDS = (
    "about team contact careers pricing product products services solutions blog news press events "
    "docs guide tutorial getting started help support faq community forum shop store cart collections "
    "summer winter sale new arrivals women men kids home garden kitchen travel recipes health fitness "
    "tech review best how to make your first project update release notes annual report research "
    "policy privacy terms cookies sustainability investors partners customers stories case study "
    "download install features compare plans enterprise education students library archive gallery "
    "video podcast photos music sports finance markets world india europe local weather science"
).split()
SECTIONS = ["about", "blog", "news", "products", "services", "shop", "docs", "help", "support", "careers",
            "en", "en-us", "en-in", "category", "collections", "articles", "events", "research", "p", "posts"]
UTM = ["utm_source=newsletter&utm_medium=email", "utm_source=twitter", "ref=homepage", "lang=en", "page=2", "sort=price"]

BRAND_SUBDOMAINS = ["www", "www", "accounts", "login", "signin", "secure", "account", "mail", "help", "support", "my", "app"]
BRAND_PATHS = [
    "/", "/signin", "/login", "/account", "/account/settings", "/myaccount/summary", "/help", "/support/contact",
    "/security", "/privacy", "/settings/security", "/inbox", "/orders", "/billing", "/en-us/", "/{w}",
    "/{w}/{w}-{w}", "/search?q={w}", "/{w}?utm_source=email",
]


def _slug(rng, lo=2, hi=6):
    return "-".join(rng.sample(WORDS, rng.randint(lo, hi)))


def _random_path(rng: random.Random) -> str:
    kind = rng.randrange(9)
    sec = rng.choice(SECTIONS)
    if kind == 0:
        path = f"/{sec}"
    elif kind == 1:
        path = f"/{sec}/{_slug(rng)}"
    elif kind == 2:
        path = f"/{sec}/{rng.randint(2015, 2026)}/{rng.randint(1, 12):02d}/{_slug(rng)}"
    elif kind == 3:
        path = f"/{sec}/{_slug(rng)}.html"
    elif kind == 4:
        path = f"/{sec}/{rng.choice(WORDS)}/{rng.randint(100, 999999)}"
    elif kind == 5:
        path = f"/search?q={'+'.join(rng.sample(WORDS, rng.randint(1, 3)))}"
    elif kind == 6:
        path = f"/{rng.choice(WORDS)}{rng.choice(['', str(rng.randint(1, 99))])}/{rng.choice(WORDS)}-{rng.choice(WORDS)}"
    elif kind == 7:
        path = f"/{sec}/{_slug(rng, 1, 3)}/"
    else:
        path = f"/index.php?id={rng.randint(1, 5000)}&{rng.choice(['cat', 'page', 'p'])}={rng.randint(1, 40)}"
    if "?" not in path and rng.random() < 0.15:
        path += "?" + rng.choice(UTM)
    return path


def deep_links(homepages, n: int, seed: int = 0) -> list[str]:
    """n legitimate deep links built on hosts taken from legitimate homepage URLs."""
    rng = random.Random(seed)
    hosts = []
    for u in homepages:
        p = parse_url(u)
        if p.host:
            hosts.append((p.scheme or "https", p.host))
    out = []
    for _ in range(n):
        scheme, host = rng.choice(hosts)
        if rng.random() < 0.3 and host.startswith("www."):
            host = host[4:]
        out.append(f"{scheme}://{host}{_random_path(rng)}")
    return out


def brand_urls(per_brand: int = 150, seed: int = 0) -> list[str]:
    """Legitimate URLs on brands' official domains, including their real sign-in pages."""
    rng = random.Random(seed)
    out = []
    for domains in OFFICIAL_DOMAINS.values():
        for _ in range(per_brand):
            sub = rng.choice(BRAND_SUBDOMAINS)
            host = rng.choice(domains) if rng.random() < 0.15 else f"{sub}.{rng.choice(domains)}"
            path = rng.choice(BRAND_PATHS)
            while "{w}" in path:
                path = path.replace("{w}", rng.choice(WORDS), 1)
            out.append(f"https://{host}{path}")
    return list(dict.fromkeys(out))
