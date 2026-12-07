from unittest.mock import patch

import pytest
import main

def test_run_analysis_wires_scanners_and_risk_engine():
    parsed = {
        "original_url": "https://sample.com",
        "normalized_url": "https://sample.com",
        "hostname": "sample.com",
        "scheme": "https",
    }
    lexical = {"signals": [], "features": {}}
    domain = {
        "status": "ok",
        "dns": {"statuses": {"A": "ok"}},
        "rdap": {"status": "not_found"},
        "signals": [],
    }
    brand = {"status": "no_brand_detected", "matches": []}
    tls = {"status": "verified", "signals": []}

    with patch.object(main, "scan_url", return_value={
        "parsed_url": parsed,
        "lexical_analysis": lexical,
    }), patch.object(main, "analyze_domain", return_value=domain), \
         patch.object(main, "analyze_brand", return_value=brand), \
         patch.object(main, "analyze_tls", return_value=tls), \
         patch.object(main, "lookup_certificate_transparency", return_value={"status": "ok"}):
        result = main.run_analysis("https://sample.com")

    assert result["assessment"]["classification"] == "No Strong Warning Signs"
    assert result["assessment"]["risk_score"] == 0

def test_invalid_url_raises_instead_of_returning_reassuring_verdict():
    with patch.object(main, "scan_url", side_effect=ValueError("Invalid URL")):
        with pytest.raises(ValueError):
            main.run_analysis("https://")
