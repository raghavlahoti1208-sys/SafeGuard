import pytest

from core.risk_engine import score_url, load_config, classify_score

PARSED = {
    "original_url": "https://sample.com",
    "normalized_url": "https://sample.com",
    "hostname": "sample.com",
    "scheme": "https",
}

def completed_modules(lexical=None, brand=None, domain=None, tls=None):
    return {
        "lexical": lexical or {"signals": [], "features": {}},
        "brand": brand or {"status": "no_brand_detected", "matches": []},
        "domain": domain or {
            "status": "ok",
            "dns": {"statuses": {"A": "ok"}},
            "rdap": {"status": "not_found"},
            "signals": [],
        },
        "tls": tls or {"status": "verified", "signals": []},
    }

def test_config_is_valid():
    config = load_config()
    assert sum(config["categories"].values()) == 100

def test_empty_signals_do_not_create_risk():
    result = score_url(PARSED, completed_modules())
    assert result["risk_score"] == 0
    assert result["classification"] == "No Strong Warning Signs"

def test_brand_impersonation_is_at_least_suspicious():
    modules = completed_modules(
        brand={
            "status": "matches_found",
            "matches": [{
                "brand": "Google",
                "similarity_type": "digit_substitution",
                "evidence": {"matched_token": "g00gle"},
            }],
        }
    )
    result = score_url(PARSED, modules)
    assert result["risk_score"] >= 25
    assert result["classification"] in {"Suspicious", "High Risk"}

def test_userinfo_is_at_least_suspicious():
    modules = completed_modules({
        "signals": [{
            "name": "userinfo_present",
            "evidence": {"hostname": "evil.com"},
        }],
        "features": {},
    })
    result = score_url(PARSED, modules)
    assert result["risk_score"] >= 25

def test_double_encoding_is_not_no_warning():
    modules = completed_modules({
        "signals": [{
            "name": "double_encoding",
            "evidence": {"path_double_encoded": True},
        }],
        "features": {},
    })
    result = score_url(PARSED, modules)
    assert result["risk_score"] >= 10

def test_unknown_signal_fails_loudly():
    modules = completed_modules({
        "signals": [{"name": "not_configured_signal", "evidence": {}}],
        "features": {},
    })
    with pytest.raises(ValueError, match="Signals missing"):
        score_url(PARSED, modules)

@pytest.mark.parametrize(
    "score, expected",
    [
        (0, "No Strong Warning Signs"),
        (9, "No Strong Warning Signs"),
        (10, "Low Risk"),
        (24, "Low Risk"),
        (25, "Suspicious"),
        (49, "Suspicious"),
        (50, "High Risk"),
        (100, "High Risk"),
    ],
)
def test_classification_boundaries(score, expected):
    assert classify_score(score) == expected

def test_official_domain_suppresses_weak_lexical_signal():
    modules = completed_modules({
        "signals": [{
            "name": "long_url",
            "evidence": {"length": 300},
        }],
        "features": {},
    }, brand={"status": "allowlisted_domain_match", "matches": []})
    result = score_url(PARSED, modules)
    assert result["risk_score"] == 0
    assert len(result["suppressed_weak_lexical_signals"]) == 1


def test_any_configured_strong_signal_has_suspicious_floor():
    modules = completed_modules({
        "signals": [{
            "name": "double_encoding",
            "evidence": {"path_double_encoded": True},
        }],
        "features": {},
    })
    result = score_url(PARSED, modules)
    assert result["risk_score"] >= 25
    assert result["classification"] in {"Suspicious", "High Risk"}


def test_untrusted_certificate_is_at_least_low_risk():
    modules = completed_modules(tls={
        "status": "incomplete_or_untrusted_chain",
        "signals": [{
            "name": "incomplete_or_untrusted_chain",
            "evidence": "untrusted certificate chain",
        }],
    })
    result = score_url(PARSED, modules)
    assert result["risk_score"] >= 10
    assert result["classification"] in {"Low Risk", "Suspicious", "High Risk"}
