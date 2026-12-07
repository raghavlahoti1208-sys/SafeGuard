from scanners.brand_detector import analyze_brand

def test_digit_substitution_brand_names():
    cases = {
        "https://g00gle-login.example": "Google",
        "https://amaz0n-account.example": "Amazon",
        "https://paypa1-verify.example": "PayPal",
        "https://micros0ft-support.example": "Microsoft",
    }
    for url, expected_brand in cases.items():
        result = analyze_brand(url)
        assert any(match["brand"] == expected_brand for match in result["matches"]), url

def test_brand_in_subdomain_is_detected():
    result = analyze_brand("https://google.com.evil.example")
    assert any(match["brand"] == "Google" for match in result["matches"])
