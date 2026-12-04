"""Heuristic checks for phishing URLs."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".loan", ".win", ".gdn", ".icu", ".cam", ".cfd", ".cyou",
}

BRAND_KEYWORDS = {
    "paypal", "apple", "google", "microsoft", "amazon", "netflix",
    "facebook", "instagram", "whatsapp", "tiktok", "twitter",
    "linkedin", "dropbox", "adobe", "steam", "ebay", "wellsfargo",
    "bankofamerica", "chase", "citibank", "dhl", "fedex", "ups",
}

REDIRECT_PARAMS = re.compile(r"(url|redirect|redir|dest|goto|link|target)=", re.I)


@dataclass(frozen=True)
class Signal:
    name: str
    score: int        # 1–3: 1=low, 2=medium, 3=high
    description: str


def _extract(url: str) -> tuple[str, str, str]:
    """Return (scheme, hostname, path+query)."""
    parsed = urlparse(url if "://" in url else "http://" + url)
    return parsed.scheme, parsed.hostname or "", parsed.path + "?" + parsed.query


def check(url: str) -> list[Signal]:
    signals: list[Signal] = []
    _, host, rest = _extract(url)
    full = url.lower()

    # IP address instead of domain
    try:
        ipaddress.ip_address(host)
        signals.append(Signal("IP address used as host", 3,
            f"{host!r} is a raw IP — legitimate sites use domain names"))
    except ValueError:
        pass

    # Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            signals.append(Signal("Suspicious TLD", 2,
                f"TLD {tld!r} is heavily abused for phishing"))
            break

    # Brand keyword in subdomain (not in registrable domain)
    parts = host.split(".")
    if len(parts) > 2:
        subdomains = ".".join(parts[:-2]).lower()
        for brand in BRAND_KEYWORDS:
            if brand in subdomains:
                signals.append(Signal("Brand name in subdomain", 3,
                    f"{brand!r} appears in the subdomain — classic spoofing pattern"))
                break

    # Brand keyword in domain but domain is not the brand
    registrable = ".".join(parts[-2:]) if len(parts) >= 2 else host
    for brand in BRAND_KEYWORDS:
        if brand in registrable and not registrable.startswith(brand + "."):
            signals.append(Signal("Brand name embedded in domain", 2,
                f"{brand!r} embedded in {registrable!r} — typosquatting pattern"))
            break

    # @ symbol in URL (redirects browser to the part after @)
    if "@" in url:
        signals.append(Signal("'@' character in URL", 3,
            "Browser ignores everything before '@', used to hide real destination"))

    # Excessive subdomains (more than 3 dots in host)
    if host.count(".") >= 4:
        signals.append(Signal("Excessive subdomains", 2,
            f"{host!r} has {host.count('.')} dots — common in phishing kits"))

    # Long URL
    if len(url) > 100:
        signals.append(Signal("Unusually long URL", 1,
            f"URL length is {len(url)} characters — may hide the real destination"))

    # Many hyphens in domain
    hyphens = host.count("-")
    if hyphens >= 3:
        signals.append(Signal("Many hyphens in domain", 2,
            f"{host!r} contains {hyphens} hyphens — often used to mimic brands"))

    # Open redirect parameter
    if REDIRECT_PARAMS.search(rest):
        signals.append(Signal("Open redirect parameter", 2,
            "URL contains a redirect parameter — may forward victim to phishing page"))

    # Hexadecimal / percent-encoded host
    if re.search(r"%[0-9a-f]{2}", host, re.I):
        signals.append(Signal("Encoded characters in host", 3,
            "Host contains percent-encoded characters — obfuscation technique"))

    # Double slash after path start (e.g. http://evil.com//paypal.com)
    if re.search(r"https?://[^/]+//.+", full):
        signals.append(Signal("Double slash in path", 2,
            "Double slash can confuse parsers into thinking the path is a new host"))

    return signals
