import pytest

from core.risk_engine import score_url

PARSED_HTTPS = {
    "original_url": "https://sample.com",
    "normalized_url": "https://sample.com",
    "hostname": "sample.com",
    "scheme": "https",
}


def modules_with_tls(tls):
    return {
        "lexical": {"signals": [], "features": {}},
        "brand": {"status": "no_brand_detected", "matches": []},
        "domain": {
            "status": "ok",
            "dns": {"statuses": {"A": "ok"}},
            "rdap": {"status": "not_found"},
            "signals": [],
        },
        "tls": tls,
    }


@pytest.mark.parametrize(
    "status",
    [
        "timeout",
        "connection_reset",
        "connection_failed",
        "no_approved_public_ip",
        "skipped",
        "not_run",
        "no_tls",
    ],
)
def test_incomplete_tls_check_is_inconclusive_not_clean(status):
    result = score_url(
        PARSED_HTTPS,
        modules_with_tls({"status": status, "tls_available": False, "signals": []}),
    )
    assert result["classification"] == "Inconclusive"
    assert result["risk_score"] == 0
    assert "tls" in result["analysis_coverage"]["missing_modules"]
    assert result["analysis_coverage"]["coverage_percent"] == 75


@pytest.mark.parametrize(
    "signal_name",
    ["self_signed_certificate", "incomplete_or_untrusted_chain"],
)
def test_certificate_trust_failure_is_detected_as_low_risk(signal_name):
    result = score_url(
        PARSED_HTTPS,
        modules_with_tls({
            "status": signal_name,
            "tls_available": True,
            "signals": [{"name": signal_name, "evidence": "certificate verification failed"}],
        }),
    )
    assert result["risk_score"] == 10
    assert result["classification"] == "Low Risk"
    assert "tls" not in result["analysis_coverage"]["missing_modules"]


def test_tls_timeout_does_not_override_independent_suspicious_evidence():
    modules = modules_with_tls({"status": "timeout", "tls_available": False, "signals": []})
    modules["lexical"]["signals"] = [{"name": "userinfo_present", "evidence": {"hostname": "sample.com"}}]
    result = score_url(PARSED_HTTPS, modules)
    assert result["classification"] == "Suspicious"
    assert result["risk_score"] >= 25
