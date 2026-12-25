from __future__ import annotations

import ipaddress
import math
from collections import Counter
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "buzz", "click", "work",
    "zip", "mov", "support", "rest", "cam", "icu",
})

SENSITIVE_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update",
    "banking", "wallet", "confirm", "password", "auth", "billing",
    "recover", "suspend", "unlock",
)

PROTECTED_BRANDS = (
    "paypal", "microsoft", "google", "amazon", "apple", "netflix",
    "github", "linkedin", "hdfcbank", "icicibank", "sbi", "dropbox",
    "instagram", "facebook",
)

FEATURE_NAMES = (
    "url_length",
    "hostname_length",
    "path_length",
    "subdomain_count",
    "has_ip_literal",
    "has_at_symbol",
    "has_punycode",
    "hyphen_count",
    "digit_count",
    "digit_ratio",
    "host_entropy",
    "is_https",
    "suspicious_tld",
    "sensitive_keyword_count",
    "min_brand_distance",
    "double_slash_in_path",
    "query_param_count",
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def levenshtein_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance between two lowercase strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def normalize_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if "://" not in cleaned:
        cleaned = f"http://{cleaned}"
    return cleaned


def _is_ip_host(hostname: str) -> bool:
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _nearest_brand(hostname: str) -> tuple[str | None, int]:
    """Return (brand, min_distance) comparing host labels against protected brands."""
    labels = [lbl for lbl in hostname.lower().split(".") if lbl and lbl != "www"]
    if not labels:
        return None, 99

    # Exclude exact top-level registrable brand matches like paypal.com
    registrable = labels[-2] if len(labels) >= 2 else labels[0]
    best_brand: str | None = None
    best_dist = 99

    for brand in PROTECTED_BRANDS:
        # Check every label except an exact legitimate registrable domain without impersonation
        for idx, lbl in enumerate(labels):
            if lbl == brand and idx == len(labels) - 2:
                # Exact match as registrable label is legitimate unless wrapped in extra hyphens elsewhere
                return brand, 0
            # Direct edit distance (catches paypa1, micros0ft, g00gle)
            dist = levenshtein_distance(lbl, brand)
            if dist < best_dist:
                best_dist = dist
                best_brand = brand
            # Substring impersonation in subdomain/hyphens (e.g. paypal-verify)
            if brand in lbl and idx != len(labels) - 2:
                return brand, 1
            if brand in lbl and lbl != brand and "-" in lbl:
                return brand, 1

    # Ignore distance 0 when brand matched as exact registrable domain handled above
    if registrable in PROTECTED_BRANDS and len(labels) <= 3:
        return registrable, 0
    return best_brand, best_dist


@dataclass(frozen=True)
class UrlFeatures:
    url_length: int
    hostname_length: int
    path_length: int
    subdomain_count: int
    has_ip_literal: int
    has_at_symbol: int
    has_punycode: int
    hyphen_count: int
    digit_count: int
    digit_ratio: float
    host_entropy: float
    is_https: int
    suspicious_tld: int
    sensitive_keyword_count: int
    min_brand_distance: int
    double_slash_in_path: int
    query_param_count: int
    matched_brand: str | None = None

    def as_vector(self) -> list[float]:
        return [float(getattr(self, name)) for name in FEATURE_NAMES]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def extract_url_features(raw_url: str) -> UrlFeatures:
    """Extract lexical, entropy, homograph, and brand-distance features without network I/O."""
    normalized = normalize_url(raw_url)
    parsed = urlsplit(normalized)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    lower_url = normalized.lower()

    labels = [p for p in hostname.split(".") if p]
    tld = labels[-1] if labels else ""
    subdomain_count = max(0, len(labels) - 2)

    digit_count = sum(1 for c in hostname if c.isdigit())
    digit_ratio = round(digit_count / max(1, len(hostname)), 4)
    host_entropy = round(shannon_entropy(hostname), 4)

    sensitive_hits = sum(1 for kw in SENSITIVE_KEYWORDS if kw in lower_url)
    matched_brand, raw_brand_dist = _nearest_brand(hostname)
    # Transform brand distance for ML: 1..2 edit distance or subdomain impersonation -> strong phishing signal;
    # exact legitimate registrable brand match -> 0 risk encoded as higher safety distance (10).
    if raw_brand_dist == 0 and matched_brand:
        encoded_brand_dist = 10
    else:
        encoded_brand_dist = min(raw_brand_dist, 10)

    query_param_count = len([p for p in query.split("&") if p]) if query else 0

    return UrlFeatures(
        url_length=len(normalized),
        hostname_length=len(hostname),
        path_length=len(path),
        subdomain_count=subdomain_count,
        has_ip_literal=int(_is_ip_host(hostname)),
        has_at_symbol=int("@" in parsed.netloc or "@" in path),
        has_punycode=int("xn--" in hostname),
        hyphen_count=hostname.count("-"),
        digit_count=digit_count,
        digit_ratio=digit_ratio,
        host_entropy=host_entropy,
        is_https=int(parsed.scheme == "https"),
        suspicious_tld=int(tld in SUSPICIOUS_TLDS),
        sensitive_keyword_count=sensitive_hits,
        min_brand_distance=encoded_brand_dist,
        double_slash_in_path=int("//" in path),
        query_param_count=query_param_count,
        matched_brand=matched_brand if raw_brand_dist in (1, 2) else None,
    )


def explain_features(features: UrlFeatures) -> list[str]:
    """Generate deterministic analyst explanations for triggered URL indicators."""
    reasons: list[str] = []
    if features.has_ip_literal:
        reasons.append("Hostname uses a raw IP address literal instead of a domain name.")
    if features.has_punycode:
        reasons.append("Punycode (xn--) detected in hostname (potential IDN homograph).")
    if features.has_at_symbol:
        reasons.append("Contains '@' authority separator trick inside URL.")
    if features.matched_brand and features.min_brand_distance in (1, 2):
        reasons.append(
            f"Potential brand typosquatting near '{features.matched_brand}' (edit distance {features.min_brand_distance})."
        )
    if features.suspicious_tld:
        reasons.append("Uses a high-abuse top-level domain.")
    if features.host_entropy >= 3.55:
        reasons.append(f"Elevated hostname Shannon entropy ({features.host_entropy:.2f} bits).")
    if features.subdomain_count >= 3:
        reasons.append(f"Deep subdomain nesting ({features.subdomain_count} subdomain levels).")
    if features.hyphen_count >= 2:
        reasons.append(f"Multiple hyphens in hostname ({features.hyphen_count}).")
    if features.sensitive_keyword_count >= 2:
        reasons.append(
            f"Contains {features.sensitive_keyword_count} credential/account action keywords."
        )
    if not features.is_https:
        reasons.append("Does not enforce HTTPS transport.")
    if features.double_slash_in_path:
        reasons.append("Contains '//' path segment redirect pattern.")
    return reasons
