import pytest

from scanners.url_parser import parse_url


def test_normal_https_url():

    result = parse_url("https://example.com/login")

    assert result["scheme"] == "https"
    assert result["hostname"] == "example.com"
    assert result["registered_domain"] == "example.com"
    assert result["path"] == "/login"


def test_missing_scheme():

    result = parse_url("example.com/login")

    assert result["scheme"] == "https"
    assert result["normalized_url"] == "https://example.com/login"


def test_co_in_domain():

    result = parse_url("https://login.sbi.co.in")

    assert result["subdomain"] == "login"
    assert result["registered_domain"] == "sbi.co.in"


def test_ip_address():

    result = parse_url("http://192.168.1.1")

    assert result["is_ip_address"] is True
    assert result["ip_version"] == 4


def test_integer_ip_address():

    result = parse_url("http://3232235777")

    assert result["is_ip_address"] is True
    assert result["hostname"] == "192.168.1.1"


def test_userinfo_detection():

    result = parse_url("https://google.com@fakewebsite.com")

    assert result["hostname"] == "fakewebsite.com"
    assert result["has_userinfo"] is True


def test_empty_url():

    with pytest.raises(ValueError):
        parse_url("")


def test_unsupported_scheme():

    with pytest.raises(ValueError):
        parse_url("ftp://example.com")


def test_invalid_port():

    with pytest.raises(ValueError):
        parse_url("https://example.com:99999")


def test_trailing_dot():

    result = parse_url("https://example.com.")

    assert result["hostname"] == "example.com"