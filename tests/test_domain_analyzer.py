import pytest

import dns.resolver

from scanners.domain_analyzer import (
    extract_domain_information,
    analyze_dns,
    query_dns_record,
    find_rdap_server,
    calculate_domain_age,
    classify_domain_age,
    extract_rdap_information,
    generate_domain_signals,
    analyze_domain
)


# -----------------------------------------
# 1. DOMAIN EXTRACTION
# -----------------------------------------

def test_registered_domain_extraction():

    result = extract_domain_information(
        "login.sbi.co.in"
    )

    assert result["registered_domain"] == "sbi.co.in"

    assert result["is_ip"] is False


def test_private_hosting_suffix():

    result = extract_domain_information(
        "suspicious-site.pages.dev"
    )

    assert result["is_private_suffix"] is True

    assert result["registered_domain"] == (
        "suspicious-site.pages.dev"
    )


def test_ip_address_detection():

    result = extract_domain_information(
        "192.168.1.1"
    )

    assert result["is_ip"] is True


def test_idn_normalization():

    result = extract_domain_information(
        "bücher.de"
    )

    assert result["hostname"] == "xn--bcher-kva.de"


# -----------------------------------------
# 2. DNS TESTS
# -----------------------------------------

def test_dns_queries_use_correct_names(monkeypatch):

    calls = []

    class FakeResolver:
        nameservers = ["192.0.2.53"]

    def fake_query(resolver, hostname, record_type):

        calls.append((hostname, record_type))

        return {
            "status": "ok",
            "records": [],
            "ttl_seconds": 300
        }

    monkeypatch.setattr(
        "scanners.domain_analyzer.create_resolver",
        lambda: FakeResolver()
    )

    monkeypatch.setattr(
        "scanners.domain_analyzer.query_dns_record",
        fake_query
    )

    analyze_dns(
        "login.sbi.co.in",
        "sbi.co.in"
    )

    assert ("login.sbi.co.in", "A") in calls

    assert ("login.sbi.co.in", "AAAA") in calls

    assert ("login.sbi.co.in", "CNAME") in calls

    assert ("sbi.co.in", "MX") in calls

    assert ("sbi.co.in", "NS") in calls

    assert ("sbi.co.in", "TXT") in calls


def test_dns_nxdomain_status(monkeypatch):

    class FakeResolver:

        def resolve(self, hostname, record_type):

            raise dns.resolver.NXDOMAIN()

    result = query_dns_record(
        FakeResolver(),
        "nonexistent.invalid",
        "A"
    )

    assert result["status"] == "nxdomain"


def test_offline_dns():

    result = analyze_dns(
        "example.com",
        "example.com",
        offline=True
    )

    assert result["statuses"]["A"] == "offline"

    assert result["statuses"]["MX"] == "offline"


# -----------------------------------------
# 3. RDAP TESTS
# -----------------------------------------

def test_rdap_bootstrap_server_discovery():

    bootstrap = {

        "services": [

            [
                ["in"],

                ["https://rdap.example.in/rdap/"]

            ]

        ]

    }

    result = find_rdap_server(
        "example.co.in",
        bootstrap
    )

    assert result == "https://rdap.example.in/rdap/"


def test_rdap_information_extraction():

    data = {

        "ldhName": "example.com",

        "status": ["active"],

        "events": [

            {
                "eventAction": "registration",
                "eventDate": "2020-01-01T00:00:00Z"
            },

            {
                "eventAction": "expiration",
                "eventDate": "2027-01-01T00:00:00Z"
            }

        ]

    }

    result = extract_rdap_information(data)

    assert result["domain"] == "example.com"

    assert result["registration_date"] == (
        "2020-01-01T00:00:00Z"
    )

    assert result["expiration_date"] == (
        "2027-01-01T00:00:00Z"
    )


# -----------------------------------------
# 4. DOMAIN AGE TESTS
# -----------------------------------------

def test_domain_age_calculation():

    age = calculate_domain_age(
        "2020-01-01T00:00:00Z"
    )

    assert age is not None

    assert age > 0


def test_missing_registration_date():

    age = calculate_domain_age(None)

    assert age is None


def test_domain_age_tier():

    assert classify_domain_age(3) == "very_new"

    assert classify_domain_age(15) == "new"

    assert classify_domain_age(100) == "recent"

    assert classify_domain_age(500) == "established"


# -----------------------------------------
# 5. DOMAIN SIGNAL TESTS
# -----------------------------------------

def test_recent_domain_signal():

    result = generate_domain_signals(
        3,
        True,
        {"ip_analysis": []}
    )

    assert result[0]["name"] == (
        "domain_registered_under_7_days"
    )

    assert result[0]["weight"] is None


def test_shared_hosting_has_no_age_signal():

    result = generate_domain_signals(
        None,
        False,
        {"ip_analysis": []}
    )

    assert result == []


def test_non_global_ip_signal():

    dns_data = {

        "ip_analysis": [

            {
                "address": "127.0.0.1",
                "is_private": True,
                "is_loopback": True,
                "is_reserved": False,
                "is_global": False
            }

        ]

    }

    result = generate_domain_signals(
        None,
        False,
        dns_data
    )

    assert result[0]["name"] == "non_global_ip_address"


# -----------------------------------------
# 6. INTEGRATION / OFFLINE TEST
# -----------------------------------------

def test_offline_domain_analysis():

    result = analyze_domain(
        {
            "hostname": "example.com"
        },
        offline=True
    )

    assert result["registered_domain"] == "example.com"

    assert result["rdap"]["status"] == "offline"

    assert result["dns"]["statuses"]["A"] == "offline"


def test_shared_hosting_skips_rdap(monkeypatch):

    def fake_dns(hostname, registered_domain, offline=False):

        return {
            "records": {},
            "statuses": {},
            "resolver_used": [],
            "ip_analysis": []
        }

    def unexpected_rdap(*args, **kwargs):

        raise AssertionError(
            "RDAP should not be queried for shared hosting"
        )

    monkeypatch.setattr(
        "scanners.domain_analyzer.analyze_dns",
        fake_dns
    )

    monkeypatch.setattr(
        "scanners.domain_analyzer.analyze_rdap",
        unexpected_rdap
    )

    result = analyze_domain(
        {
            "hostname": "suspicious-site.pages.dev"
        }
    )

    assert result["age_meaningful"] is False

    assert result["domain_age_days"] is None

    assert result["rdap"]["status"] == (
        "not_applicable_shared_hosting"
    )

def test_private_ip_generates_non_global_ip_signal():
    result = analyze_domain({"hostname": "192.168.1.1"})
    assert result["is_ip"] is True
    assert result["dns"]["ip_analysis"][0]["is_private"] is True
    assert any(signal["name"] == "non_global_ip_address" for signal in result["signals"])
