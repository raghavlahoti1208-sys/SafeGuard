import json
import re

from pathlib import Path
from urllib.parse import unquote

from scanners.url_parser import parse_url


# --------------------------------------------------
# 1. LOAD CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

CONFIG_PATH = PROJECT_ROOT / "data" / "lexical_keywords.json"


def load_config():

    with open(CONFIG_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


CONFIG = load_config()

KEYWORD_CATEGORIES = CONFIG["keyword_categories"]

URL_SHORTENERS = set(CONFIG["url_shorteners"])

THRESHOLDS = CONFIG["thresholds"]


# --------------------------------------------------
# 2. SIGNAL GENERATOR
# --------------------------------------------------

def add_signal(signals, name, evidence):

    signals.append({
        "name": name,
        "evidence": evidence,
        "weight": None
    })


# --------------------------------------------------
# 3. HOST ANALYSIS
# --------------------------------------------------

def analyze_host(parsed, signals, features):

    hostname = parsed["hostname"]

    subdomain = parsed["subdomain"]

    # Hostname length
    features["hostname_length"] = len(hostname)

    if len(hostname) > THRESHOLDS["long_hostname"]:

        add_signal(
            signals,
            "long_hostname",
            {"length": len(hostname)}
        )

    # Hyphen count
    hyphen_count = hostname.count("-")

    features["hyphen_count"] = hyphen_count

    if hyphen_count >= THRESHOLDS["multiple_hyphens"]:

        add_signal(
            signals,
            "multiple_hyphens",
            {"count": hyphen_count}
        )

    # Digit count
    digit_count = sum(char.isdigit() for char in hostname)

    features["digit_count"] = digit_count

    if digit_count >= THRESHOLDS["multiple_digits"]:

        add_signal(
            signals,
            "multiple_digits",
            {"count": digit_count}
        )

    # Subdomain depth
    subdomain_count = (
        len(subdomain.split("."))
        if subdomain else 0
    )

    features["subdomain_count"] = subdomain_count

    if subdomain_count >= THRESHOLDS["deep_subdomains"]:

        add_signal(
            signals,
            "deep_subdomains",
            {"count": subdomain_count}
        )

    # IP address detection
    features["is_ip_address"] = parsed["is_ip_address"]

    if parsed["is_ip_address"]:

        add_signal(
            signals,
            "ip_address_host",
            {
                "hostname": hostname,
                "ip_version": parsed["ip_version"]
            }
        )

    # User information detection
    features["has_userinfo"] = parsed["has_userinfo"]

    if parsed["has_userinfo"]:

        add_signal(
            signals,
            "userinfo_present",
            {"hostname": hostname}
        )

    # Punycode detection
    punycode_labels = [
        label for label in hostname.split(".")
        if label.startswith("xn--")
    ]

    features["has_punycode"] = bool(punycode_labels)

    if punycode_labels:

        add_signal(
            signals,
            "punycode_present",
            {"labels": punycode_labels}
        )

    # URL shortener detection
    registered_domain = parsed["registered_domain"]

    is_shortened = registered_domain in URL_SHORTENERS

    features["is_shortened_url"] = is_shortened

    if is_shortened:

        add_signal(
            signals,
            "url_shortener",
            {"registered_domain": registered_domain}
        )


# --------------------------------------------------
# 4. PATH AND QUERY ANALYSIS
# --------------------------------------------------

def analyze_path_and_query(parsed, signals, features):

    path = parsed["path"]

    query = parsed["query"]

    # Combine path and query only for keyword analysis.
    searchable_text = unquote(parsed["hostname"] + "/" + path + "?" + query).lower()

    # Keyword detection
    matched_keywords = {}

    for category, keywords in KEYWORD_CATEGORIES.items():

        matches = []

        for keyword in keywords:

            pattern = (
                r"(?<![a-z0-9])"
                + re.escape(keyword.lower())
                + r"(?![a-z0-9])"
            )

            if re.search(pattern, searchable_text):

                matches.append(keyword)

        if matches:

            matched_keywords[category] = matches

    features["matched_keywords"] = matched_keywords

    if matched_keywords:

        add_signal(
            signals,
            "suspicious_keywords",
            matched_keywords
        )

    # Query length
    query_length = len(query)

    features["query_length"] = query_length

    if query_length > THRESHOLDS["long_query"]:

        add_signal(
            signals,
            "long_query",
            {"length": query_length}
        )

    # Percent encoding detection
    path_encoded = bool(
        re.search(r"%[0-9a-fA-F]{2}", path)
    )

    query_encoded = bool(
        re.search(r"%[0-9a-fA-F]{2}", query)
    )

    features["path_encoded"] = path_encoded
    features["query_encoded"] = query_encoded

    if path_encoded or query_encoded:

        add_signal(
            signals,
            "percent_encoding",
            {
                "path_encoded": path_encoded,
                "query_encoded": query_encoded
            }
        )

    # Double encoding detection
    path_double = bool(
        re.search(r"%25[0-9a-fA-F]{2}", path, re.IGNORECASE)
    )

    query_double = bool(
        re.search(r"%25[0-9a-fA-F]{2}", query, re.IGNORECASE)
    )

    features["double_encoded"] = path_double or query_double

    if features["double_encoded"]:

        add_signal(
            signals,
            "double_encoding",
            {
                "path_double_encoded": path_double,
                "query_double_encoded": query_double
            }
        )


# --------------------------------------------------
# 5. MAIN LEXICAL ANALYZER
# --------------------------------------------------

def analyze_lexical(parsed):

    signals = []

    features = {}

    original_url = parsed["original_url"]

    # Full URL length
    url_length = len(original_url)

    features["url_length"] = url_length

    if url_length > THRESHOLDS["long_url"]:

        add_signal(
            signals,
            "long_url",
            {"length": url_length}
        )

    # HTTPS information
    features["has_https"] = parsed["scheme"] == "https"

    # Host analysis
    analyze_host(parsed, signals, features)

    # Path and query analysis
    analyze_path_and_query(parsed, signals, features)

    return {
        "signals": signals,
        "features": features
    }


# --------------------------------------------------
# 6. STANDALONE ANALYSIS FUNCTION
# --------------------------------------------------

def scan_url(url):

    parsed = parse_url(url)

    return {
        "parsed_url": parsed,
        "lexical_analysis": analyze_lexical(parsed)
    }