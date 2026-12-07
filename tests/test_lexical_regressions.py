from scanners.lexical_analyzer import scan_url

def signal_names(url):
    return {item["name"] for item in scan_url(url)["lexical_analysis"]["signals"]}

def test_userinfo_trap_signal():
    assert "userinfo_present" in signal_names("https://example.com@evil.example")

def test_double_encoding_signal():
    assert "double_encoding" in signal_names("https://example.com/%252e%252e")

def test_credential_words_in_hostname_are_scanned():
    assert "suspicious_keywords" in signal_names("https://login-verify-account.example")
