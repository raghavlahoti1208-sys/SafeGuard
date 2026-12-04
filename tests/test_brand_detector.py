import pytest

from scanners.brand_detector import (
    analyze_brand,
    load_brands,
    validate_brand_database
)


def get_similarity_types(result):
    return {
        match["similarity_type"]
        for match in result["matches"]
    }


def test_brand_database_is_valid():
    brands = load_brands()
    assert validate_brand_database(brands)


def test_official_google_domain_is_allowlisted():
    result = analyze_brand("https://google.co.in")
    assert result["status"] == "allowlisted_domain_match"


def test_related_amazon_domain_is_allowlisted():
    result = analyze_brand("https://amazonaws.com")
    assert result["status"] == "allowlisted_domain_match"


def test_sbi_card_domain_is_allowlisted():
    result = analyze_brand("https://sbicard.com")
    assert result["status"] == "allowlisted_domain_match"


def test_sbi_lookalike_in_subdomain_is_detected():
    result = analyze_brand("https://sbi.co.in.secure-login.xyz")

    assert result["matches"]
    assert any(
        match["evidence"]["matched_alias"] == "sbi"
        and match["evidence"]["found_in"] == "subdomain"
        for match in result["matches"]
    )


def test_evil_sbi_domain_is_not_allowlisted():
    result = analyze_brand("https://evilsbi.co.in")

    assert result["status"] != "allowlisted_domain_match"
    assert result["no_brand_detected"] is True


def test_userinfo_is_not_treated_as_hostname():
    result = analyze_brand("https://sbi.co.in@evil.com")

    assert result["hostname"] == "evil.com"
    assert result["status"] != "allowlisted_domain_match"


def test_sbi_tld_swap_is_detected():
    result = analyze_brand("https://sbi.com")
    assert "tld_swap" in get_similarity_types(result)


def test_another_sbi_tld_swap_is_detected():
    result = analyze_brand("https://sbi.in")
    assert "tld_swap" in get_similarity_types(result)


def test_google_transposition_is_detected():
    result = analyze_brand("https://goolge.com")
    assert "damerau_levenshtein" in get_similarity_types(result)


def test_google_extra_letter_is_detected():
    result = analyze_brand("https://gooogle-login.com")

    assert "damerau_levenshtein" in get_similarity_types(result)

    match = next(
        match for match in result["matches"]
        if match["similarity_type"] == "damerau_levenshtein"
        and match["evidence"]["matched_alias"] == "google"
    )

    assert match["evidence"]["matched_token"] == "gooogle"
    assert match["evidence"]["edit_distance"] == 1
    assert match["evidence"]["found_in"] == "registered_domain"


def test_digit_substitution_is_detected():
    result = analyze_brand("https://amaz0n-login.com")
    assert "digit_substitution" in get_similarity_types(result)


def test_short_brand_noise_is_not_fuzzy_matched():
    for url in (
        "https://bsi.com",
        "https://sbs.com",
        "https://evilsbi.co.in"
    ):
        result = analyze_brand(url)
        assert result["no_brand_detected"] is True


def test_dropped_dot_pattern_is_detected():
    result = analyze_brand("https://wwwsbi.co.in")
    assert "dropped_dot" in get_similarity_types(result)


def test_ip_address_is_skipped():
    result = analyze_brand("http://192.0.2.10")

    assert result["status"] == "skipped_ip_address"
    assert result["matches"] == []


def test_case_and_trailing_dot_are_normalised():
    result = analyze_brand("HTTPS://GOOGLE.CO.IN.")
    assert result["status"] == "allowlisted_domain_match"


def test_punycode_hostname_does_not_crash():
    result = analyze_brand("https://xn--e1afmkfd.example")
    assert "status" in result
    assert "matches" in result


def test_no_match_does_not_mean_safe():
    result = analyze_brand("https://example.com")

    assert result["status"] == "no_brand_detected"
    assert result["no_brand_detected"] is True
    assert "safe" not in result