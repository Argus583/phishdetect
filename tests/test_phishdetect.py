"""Tests for phishdetect heuristics and scorer."""

import pytest

from phishdetect import analyze
from phishdetect.heuristics import check


def signal_names(url: str) -> set[str]:
    return {s.name for s in check(url)}


# --- clean URLs should produce no signals ---

def test_clean_google():
    assert check("https://google.com/search?q=hello") == []

def test_clean_github():
    assert check("https://github.com/user/repo") == []

def test_clean_query_ampersand():
    # ?page=2&id=5 must NOT trigger open-redirect
    assert check("https://example.com/items?page=2&id=5") == []


# --- individual signal checks ---

def test_ip_host():
    assert "IP address used as host" in signal_names("http://192.168.1.1/login")

def test_suspicious_tld():
    assert "Suspicious TLD" in signal_names("http://free-prize.tk/claim")

def test_brand_in_subdomain():
    names = signal_names("http://paypal.secure-login.com/verify")
    assert "Brand name in subdomain" in names

def test_brand_embedded_in_domain():
    names = signal_names("http://paypal-secure.com/login")
    assert "Brand name embedded in domain" in names

def test_at_sign():
    assert "'@' character in URL" in signal_names("http://evil.com@good.com/")

def test_long_url():
    url = "http://example.com/" + "a" * 90
    assert "Unusually long URL" in signal_names(url)

def test_many_hyphens():
    assert "Many hyphens in domain" in signal_names("http://my-secure-login-portal.com/")

def test_open_redirect():
    assert "Open redirect parameter" in signal_names(
        "http://example.com/go?redirect=http://evil.com"
    )

def test_encoded_host():
    assert "Encoded characters in host" in signal_names("http://evil%2Ecom/page")

def test_excessive_subdomains():
    assert "Excessive subdomains" in signal_names(
        "http://a.b.c.d.e.example.com/"
    )


# --- scorer risk levels ---

def test_safe_verdict():
    result = analyze("https://github.com")
    assert result.risk == "safe"
    assert result.score == 0

def test_high_verdict():
    result = analyze("http://192.168.0.1@paypal.secure-verify.tk/login?redirect=evil")
    assert result.risk == "high"

def test_is_suspicious_flag():
    assert not analyze("https://google.com").is_suspicious
    assert analyze("http://paypal.phish.tk/login").is_suspicious
