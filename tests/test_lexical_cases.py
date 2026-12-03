import pytest

from scanners.url_parser import parse_url
from scanners.lexical_analyzer import analyze_lexical


URL_CASES = [

    # --------------------------------
    # LEGITIMATE URLS
    # --------------------------------

    (
        "Google search",
        "https://www.google.com/search?q=weather",
        set()
    ),

    (
        "Google tracking URL",
        "https://www.google.com/search?"
        "source=hp&ei=123456789&"
        "q=weather+forecast&"
        "oq=weather+forecast&"
        "client=firefox-b-d&"
        "sclient=chrome&"
        "extra=" + "x" * 120,
        {"long_query"}
    ),

    (
        "Amazon product page",
        "https://www.amazon.in/dp/B0EXAMPLE123",
        set()
    ),

    (
        "Amazon tracking URL",
        "https://www.amazon.in/gp/product/B0EXAMPLE?"
        "ref_=abc123&"
        "tracking=" + "x" * 120,
        {"long_query"}
    ),

    (
        "Indian government portal",
        "https://www.incometax.gov.in/iec/foportal/"
        "help/all-topics",
        set()
    ),

    (
        "Indian government deep path",
        "https://services.india.gov.in/service/"
        "detail/example-service/category/details",
        set()
    ),

    (
        "SBI login",
        "https://retail.onlinesbi.sbi/retail/login.htm",
        set()
    ),

    (
        "Wikipedia",
        "https://en.wikipedia.org/wiki/Phishing",
        set()
    ),


    # --------------------------------
    # URLS WITH SUSPICIOUS CHARACTERISTICS
    # --------------------------------

    (
        "Multiple hyphens",
        "https://secure-login-bank-verify.com",
        {"multiple_hyphens"}
    ),

    (
        "Multiple digits",
        "https://abc123456.com",
        {"multiple_digits"}
    ),

    (
        "Deep subdomains",
        "https://a.b.c.d.example.com",
        {"deep_subdomains"}
    ),

    (
        "IP address",
        "http://192.0.2.10/login",
        {"ip_address_host", "suspicious_keywords"}
    ),

    (
        "User information",
        "https://google.com@fakewebsite.com",
        {"userinfo_present"}
    ),

    (
        "Punycode",
        "https://xn--e1afmkfd.xn--p1ai",
        {"punycode_present"}
    ),

    (
        "KYC keywords",
        "https://example.com/account/kyc/verify",
        {"suspicious_keywords"}
    ),

    (
        "URL shortener",
        "https://bit.ly/example123",
        {"url_shortener"}
    ),

    (
        "Percent encoding",
        "https://example.com/login%2Fverify",
        {"percent_encoding", "suspicious_keywords"}
    ),

    (
        "Double encoding",
        "https://example.com/login%252e",
        {"double_encoding", "percent_encoding"}
    ),

    (
        "Long URL",
        "https://example.com/" + "a" * 160,
        {"long_url"}
    ),

    (
        "Long query",
        "https://example.com/search?" + "a" * 120,
        {"long_query"}
    )
]


@pytest.mark.parametrize(
    "name,url,expected_signals",
    URL_CASES
)
def test_url_acceptance_cases(name, url, expected_signals):

    parsed = parse_url(url)

    result = analyze_lexical(parsed)

    actual_signals = {
        signal["name"]
        for signal in result["signals"]
    }

    assert expected_signals.issubset(actual_signals), (
        f"{name}: expected {expected_signals}, "
        f"received {actual_signals}"
    )

if __name__ == "__main__":

    print("\n" + "=" * 100)
    print("                 SAFEGUARD - LEXICAL ACCEPTANCE REPORT")
    print("=" * 100)

    legitimate_signal_count = 0

    for name, url, expected in URL_CASES:

        parsed = parse_url(url)

        result = analyze_lexical(parsed)

        actual = {
            signal["name"]
            for signal in result["signals"]
        }

        found = expected.issubset(actual)

        is_legitimate = URL_CASES.index(
            (name, url, expected)
        ) < 8

        if is_legitimate and actual:
            legitimate_signal_count += 1

        print(f"\nTest: {name}")
        print(f"URL: {url}")
        print(f"Signals: {sorted(actual)}")
        print(f"Expected signals found: {found}")

    print("\n" + "=" * 100)

    print(
        "Legitimate URLs triggering signals:",
        legitimate_signal_count,
        "/ 8"
    )

    print("=" * 100)