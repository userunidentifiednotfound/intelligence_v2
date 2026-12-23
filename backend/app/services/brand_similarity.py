from __future__ import annotations

from typing import Any

import tldextract

_extract = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)

TLD_SWAPS = ["com", "net", "org", "co", "io", "app", "info", "online", "site", "xyz", "shop", "live"]
SUBSTITUTIONS = {"a": "4", "e": "3", "i": "1", "l": "1", "o": "0", "s": "5", "g": "9", "b": "8", "t": "7", "z": "2"}
HOMOGLYPHS = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "i": "\u0456", "c": "\u0441", "p": "\u0440", "x": "\u0445", "y": "\u0443"}
COMBOSQUAT_SUFFIXES = ["-login", "-secure", "-verify", "-support", "-portal", "-account", "-update", "-help", "-billing"]
COMBOSQUAT_PREFIXES = ["my", "get", "go"]
COMBOSQUAT_SUFFIXES_2 = ["-app", "-online", "-service", "-careers"]
BIGRAM_COMMON = ("rn", "vv", "cl")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _bigrams(s: str) -> set[str]:
    s = f" {s} "
    return {s[i : i + 2] for i in range(max(0, len(s) - 1))}


def ngram_jaccard(a: str, b: str) -> float:
    ba, bb = _bigrams(a), _bigrams(b)
    if not ba or not bb:
        return 0.0
    return len(ba & bb) / len(ba | bb)


def skeleton(label: str) -> str:
    """Map common Unicode homoglyphs to Latin and remove hyphens/digits for comparison."""
    out = []
    cyr_to_lat = {v: k for k, v in HOMOGLYPHS.items()}
    for ch in label.lower():
        if ch in cyr_to_lat:
            out.append(cyr_to_lat[ch])
        elif ch.isalnum():
            out.append(ch)
    return "".join(out)


def similarity_score(candidate_label: str, brand_label: str) -> float:
    c = skeleton(candidate_label)
    b = skeleton(brand_label)
    if not c or not b:
        return 0.0
    dist = levenshtein(c, b)
    lev = max(0.0, 1.0 - dist / max(len(c), len(b)))
    jac = ngram_jaccard(c, b)
    # Extra weight for a short edit distance against a long brand label.
    score = 0.65 * lev + 0.35 * jac
    if dist == 1 and len(b) >= 6:
        score = max(score, 0.78)
    if c == b:
        score = max(score, 0.95)
    # Combosquats can have low edit similarity but a very high containment signal.
    if len(b) >= 4 and b in c and len(c) <= len(b) + 16:
        score = max(score, 0.72)
    return round(min(score, 0.99), 3)


def _to_ascii(label: str, tld: str) -> str | None:
    try:
        ascii_label = label.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not ascii_label or len(ascii_label) > 63:
        return None
    return f"{ascii_label}.{tld}"


def generate_candidates(domain: str) -> list[dict[str, Any]]:
    ext = _extract(domain.lower())
    label = ext.domain or domain.split(".")[0]
    tld = ext.suffix or "com"
    root = f"{label}.{tld}"
    results: dict[str, dict[str, Any]] = {}

    def add(candidate_label: str, candidate_tld: str, technique: str, note: str | None = None) -> None:
        if not candidate_label or "." in candidate_label or " " in candidate_label:
            return
        ascii_domain = _to_ascii(candidate_label, candidate_tld)
        if not ascii_domain or ascii_domain == root or ascii_domain == domain.lower():
            return
        if ascii_domain in results:
            return
        unicode_display = f"{candidate_label}.{candidate_tld}"
        results[ascii_domain] = {
            "candidate_domain": ascii_domain,
            "punycode": ascii_domain,
            "display_domain": unicode_display,
            "technique": technique,
            "note": note,
            "matched_brand": root,
            "similarity_score": similarity_score(candidate_label, label),
            "is_punycode": ascii_domain.startswith("xn--"),
            "label": candidate_label,
            "tld": candidate_tld,
        }

    low = label.lower()
    # Character substitution
    count = 0
    for i, ch in enumerate(low):
        if ch in SUBSTITUTIONS and count < 10:
            add(low[:i] + SUBSTITUTIONS[ch] + low[i + 1 :], tld, "character_substitution")
            count += 1
    # Character omission
    if len(low) >= 4:
        for i in range(min(len(low), 7)):
            add(low[:i] + low[i + 1 :], tld, "character_omission")
    # Character repetition / insertion
    for i in range(min(len(low), 5)):
        add(low[: i + 1] + low[i] + low[i + 1 :], tld, "character_insertion")
    # Hyphenation
    for i in range(1, min(len(low), 4)):
        add(low[:i] + "-" + low[i:], tld, "hyphenation")
    # Keyboard-adjacent / multi-character substitutions
    if "m" in low:
        add(low.replace("m", "rn", 1), tld, "homoglyph_ascii", "m replaced by rn")
    if "w" in low:
        add(low.replace("w", "vv", 1), tld, "homoglyph_ascii", "w replaced by vv")
    if "d" in low:
        add(low.replace("d", "cl", 1), tld, "homoglyph_ascii", "d replaced by cl")
    # Combosquats
    for suffix in COMBOSQUAT_SUFFIXES:
        add(low + suffix, tld, "combosquat", f"brand plus '{suffix}'")
    for prefix in COMBOSQUAT_PREFIXES:
        add(prefix + low, tld, "combosquat", f"'{prefix}' plus brand")
    for suffix in COMBOSQUAT_SUFFIXES_2[:2]:
        add(low + suffix, "com" if tld != "com" else tld, "combosquat", f"brand plus '{suffix}'")
    # TLD variations
    for alt in TLD_SWAPS:
        if alt != tld and alt != ext.suffix:
            add(low, alt, "tld_variation", f"same name with .{alt}")
    # Unicode homoglyph (IDNA / punycode)
    for i, ch in enumerate(low):
        if ch in HOMOGLYPHS:
            add(low[:i] + HOMOGLYPHS[ch] + low[i + 1 :], tld, "unicode_homoglyph", "Unicode lookalike character (IDNA)")
            break
    if len(low) > 1:
        for i in range(1, len(low)):
            if low[i] in HOMOGLYPHS and low[i] != low[0]:
                add(low[:i] + HOMOGLYPHS[low[i]] + low[i + 1 :], tld, "unicode_homoglyph", "Unicode lookalike character (IDNA)")
                break

    # Bound total work and drop obviously weak candidates.
    candidates = [c for c in results.values() if c["similarity_score"] >= 0.55]
    candidates.sort(key=lambda c: (-c["similarity_score"], c["candidate_domain"]))
    return candidates[:60]
