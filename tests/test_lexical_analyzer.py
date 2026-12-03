import pytest

from scanners.url_parser import parse_url
from scanners.lexical_analyzer import analyze_lexical


def get_signal_names(url):

    parsed = parse_url(url)

    result = analyze_lexical(parsed)

    return {
        signal["name"]
        for signal in result["signals"]
    }


def test_hyphen_detection():

    signals = get_signal_names(
        "https://secure-login-bank-verify.com"
    )

    assert "multiple_hyphens" in signals


def test_digit_detection():

    signals = get_signal_names(
        "https://abc123456.com"
    )

    assert "multiple_digits" in signals


def test_deep_subdomain_detection():

    signals = get_signal_names(
        "https://a.b.c.d.example.com"
    )

    assert "deep_subdomains" in signals


def test_ip_detection():

    signals = get_signal_names(
        "http://192.0.2.10/login"
    )

    assert "ip_address_host" in signals


def test_userinfo_detection():

    signals = get_signal_names(
        "https://google.com@fakewebsite.com"
    )

    assert "userinfo_present" in signals


def test_punycode_detection():

    signals = get_signal_names(
        "https://xn--e1afmkfd.xn--p1ai"
    )

    assert "punycode_present" in signals


def test_keyword_detection():

    signals = get_signal_names(
        "https://example.com/account/kyc/verify"
    )

    assert "suspicious_keywords" in signals


def test_shortener_detection():

    signals = get_signal_names(
        "https://bit.ly/example123"
    )

    assert "url_shortener" in signals


def test_percent_encoding():

    signals = get_signal_names(
        "https://example.com/login%2Fverify"
    )

    assert "percent_encoding" in signals


def test_double_encoding():

    signals = get_signal_names(
        "https://example.com/login%252e"
    )

    assert "double_encoding" in signals


def test_long_query():

    url = (
        "https://example.com/search?"
        + "a" * 120
    )

    signals = get_signal_names(url)

    assert "long_query" in signals


def test_signal_has_evidence_and_weight():

    parsed = parse_url(
        "https://secure-login-bank-verify.com"
    )

    result = analyze_lexical(parsed)

    assert len(result["signals"]) > 0

    for signal in result["signals"]:

        assert "name" in signal
        assert "evidence" in signal
        assert "weight" in signal

        assert signal["weight"] is None


def test_no_verdict_returned():

    parsed = parse_url("https://example.com")

    result = analyze_lexical(parsed)

    assert "verdict" not in result
    assert "is_malicious" not in result