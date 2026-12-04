"""Homoglyph tables shared by the feature extractor (defence) and the attack generator (offence).

Escapes are used on purpose: many of these characters are visually identical to ASCII,
so writing them literally would make the source impossible to review.
"""

# ASCII letter -> Unicode look-alikes an attacker can substitute.
HOMOGLYPHS: dict[str, list[str]] = {
    "a": ["а", "ɑ", "α"],  # Cyrillic a, Latin alpha, Greek alpha
    "c": ["с", "ϲ"],            # Cyrillic es, Greek lunate sigma
    "d": ["ԁ"],                      # Cyrillic komi de
    "e": ["е"],                      # Cyrillic ie
    "g": ["ɡ"],                      # Latin script g
    "h": ["һ"],                      # Cyrillic shha
    "i": ["і", "ı"],            # Cyrillic i, dotless i
    "j": ["ј"],                      # Cyrillic je
    "k": ["κ"],                      # Greek kappa
    "l": ["ӏ", "ⅼ"],            # Cyrillic palochka, roman numeral fifty
    "n": ["ո"],                      # Armenian vo
    "o": ["о", "ο"],            # Cyrillic o, Greek omicron
    "p": ["р"],                      # Cyrillic er
    "q": ["ԛ"],                      # Cyrillic qa
    "s": ["ѕ"],                      # Cyrillic dze
    "u": ["υ"],                      # Greek upsilon
    "v": ["ν"],                      # Greek nu
    "w": ["ԝ"],                      # Cyrillic we
    "x": ["х"],                      # Cyrillic ha
    "y": ["у"],                      # Cyrillic u
}

# Digit/leet substitutions used in typosquats (paypa1, g00gle).
LEET: dict[str, str] = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5", "b": "8", "g": "9", "t": "7"}

# Reverse map: any look-alike -> the ASCII letter it imitates.
SKELETON_MAP: dict[str, str] = {}
for _ascii, _glyphs in HOMOGLYPHS.items():
    for _g in _glyphs:
        SKELETON_MAP[_g] = _ascii
for _ascii, _digit in LEET.items():
    SKELETON_MAP.setdefault(_digit, _ascii)


def skeleton(text: str) -> str:
    """Map look-alike characters back to ASCII and drop hyphens: 'pаy-pa1' -> 'paypal'."""
    return "".join(SKELETON_MAP.get(ch, ch) for ch in text.lower()).replace("-", "")
