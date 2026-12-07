import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "config" / "risk_weights.json"

CLASSIFICATION_THRESHOLDS = [
    (50, "High Risk"),
    (25, "Suspicious"),
    (10, "Low Risk"),
    (0, "No Strong Warning Signs"),
]

SIGNAL_ALIASES = {
    "newly_registered_domain": "recent_domain_registration",
    "domain_age_low": "recent_domain_registration",
    "brand_impersonation": "possible_brand_impersonation",
    "expired_certificate": "certificate_expired",
    "self_signed": "self_signed_certificate",
    "self_signed_cert": "self_signed_certificate",
    "certificate_hostname_mismatch": "hostname_mismatch",
    "hostname_verification_failed": "hostname_mismatch",
    "ip_host": "ip_address_host",
    "has_userinfo": "userinfo_present",
    "double_url_encoding": "double_encoding",
    "shortened_url": "url_shortener",
}

def load_config():
    with CONFIG_PATH.open(encoding="utf-8") as file:
        config = json.load(file)
    categories, signals = config.get("categories"), config.get("signals")
    if not isinstance(categories, dict) or not isinstance(signals, dict):
        raise ValueError("Invalid risk configuration.")
    if sum(categories.values()) != 100:
        raise ValueError("Category caps must add up to exactly 100.")
    for name, cap in categories.items():
        if isinstance(cap, bool) or not isinstance(cap, (int, float)) or cap < 0:
            raise ValueError(f"Invalid category cap: {name}")
    for name, details in signals.items():
        if not isinstance(details, dict):
            raise ValueError(f"Invalid signal configuration: {name}")
        weight = details.get("weight")
        if isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight < 0:
            raise ValueError(f"Invalid weight for signal: {name}")
        if details.get("category") not in categories:
            raise ValueError(f"Unknown category for signal: {name}")
        if not isinstance(details.get("strong", False), bool):
            raise ValueError(f"Invalid strong flag for signal: {name}")
    return config

def normalize_signal_name(name):
    return SIGNAL_ALIASES.get(name, name)

def evidence_dict(evidence):
    if isinstance(evidence, dict):
        return evidence
    return {} if evidence is None else {"detail": str(evidence)}

def collect_signals(module_results):
    collected = []
    for module_name in ("lexical", "domain", "tls"):
        result = module_results.get(module_name) or {}
        for signal in result.get("signals", []) or []:
            if isinstance(signal, dict) and signal.get("name"):
                collected.append({
                    "name": normalize_signal_name(signal["name"]),
                    "evidence": evidence_dict(signal.get("evidence")),
                })

    brand = module_results.get("brand") or {}
    matches = brand.get("matches", []) or []
    if matches:
        collected.append({
            "name": "possible_brand_impersonation",
            "evidence": {
                "matches": [
                    {
                        "brand": match.get("brand"),
                        "similarity_type": match.get("similarity_type"),
                        "evidence": evidence_dict(match.get("evidence")),
                    }
                    for match in matches
                ],
                "techniques": sorted({
                    str(match.get("similarity_type", "unknown"))
                    for match in matches
                }),
            },
        })
    return collected

def deduplicate_signals(signals):
    seen, result = set(), []
    for signal in signals:
        key = (signal["name"], json.dumps(signal["evidence"], sort_keys=True, default=str))
        if key not in seen:
            seen.add(key)
            result.append(signal)
    return result

def get_analysis_coverage(parsed, module_results):
    applicable = ["lexical", "brand", "domain"]
    if parsed.get("scheme") == "https":
        applicable.append("tls")
    completed, missing = [], {}
    for module in applicable:
        result = module_results.get(module)
        if not isinstance(result, dict):
            missing[module] = module_results.get(module + "_error", "Module did not complete.")
            continue
        if module == "domain":
            if result.get("status") in ("offline", "skipped", "error"):
                missing[module] = result.get("reason", result.get("status"))
                continue
            dns_statuses = result.get("dns", {}).get("statuses", {})
            rdap_status = result.get("rdap", {}).get("status")
            attempted = any(v not in (None, "offline", "not_run") for v in dns_statuses.values())
            attempted = attempted or rdap_status not in (
                None, "offline", "not_run", "not_applicable",
                "not_applicable_shared_hosting"
            )
            if not attempted and not result.get("is_ip"):
                missing[module] = "DNS and RDAP did not complete."
                continue
        if module == "tls":
            # A TLS attempt that never reached a certificate/handshake
            # result is not a completed security check. A timeout must
            # never be interpreted as a clean certificate.
            incomplete_tls_statuses = {
                "skipped",
                "not_run",
                "not_checked",
                "timeout",
                "connection_reset",
                "connection_failed",
                "no_approved_public_ip",
                "invalid_hostname",
                "invalid_port",
                "port_not_allowed",
                "no_tls",
            }
            if result.get("status") in incomplete_tls_statuses:
                missing[module] = result.get(
                    "reason",
                    result.get("status", "TLS analysis did not complete."),
                )
                continue
        completed.append(module)
    return {
        "applicable_modules": applicable,
        "completed_modules": completed,
        "missing_modules": missing,
        "coverage_percent": round(100 * len(completed) / len(applicable)) if applicable else 100,
    }

def classify_score(score):
    for threshold, label in CLASSIFICATION_THRESHOLDS:
        if score >= threshold:
            return label
    return "No Strong Warning Signs"

def defang_url(url):
    return str(url).replace("://", "[://]").replace(".", "[.]")

def score_url(parsed, module_results):
    config = load_config()
    raw = deduplicate_signals(collect_signals(module_results))
    unknown = sorted({s["name"] for s in raw if s["name"] not in config["signals"]})
    if unknown:
        raise ValueError("Signals missing from risk_weights.json: " + ", ".join(unknown))

    brand_result = module_results.get("brand") or {}
    official_match = brand_result.get("status") == "allowlisted_domain_match"
    scored, suppressed = [], []
    for signal in raw:
        details = config["signals"][signal["name"]]
        if official_match and details["category"] == "lexical" and not details.get("strong", False):
            suppressed.append(signal)
            continue
        scored.append({
            "name": signal["name"],
            "evidence": signal["evidence"],
            "weight": float(details["weight"]),
            "category": details["category"],
            "strong": details.get("strong", False),
            "exclusive_group": details.get("exclusive_group"),
        })

    lexical = module_results.get("lexical") or {}
    features = lexical.get("features", {})
    matched = features.get("matched_keywords", {})
    host = (parsed.get("hostname") or "").lower()
    keyword_text = json.dumps(matched, ensure_ascii=False).lower() + " " + host
    credential_terms = ("login", "signin", "sign-in", "verify", "verification",
                        "account", "password", "credential", "payment", "wallet",
                        "kyc", "update", "confirm")
    matched_credential_terms = [term for term in credential_terms if term in keyword_text]
    credential_lure = len(set(matched_credential_terms)) >= 2

    # Require multiple credential/action terms before treating the URL as
    # a credential lure. A single word such as "login" is weak evidence.
    if credential_lure and not any(s["name"] == "credential_lure" for s in scored):
        details = config["signals"]["credential_lure"]
        scored.append({
            "name": "credential_lure",
            "evidence": {"hostname": host, "matched_terms": matched_credential_terms},
            "weight": float(details["weight"]),
            "category": details["category"],
            "strong": details.get("strong", False),
            "exclusive_group": None,
        })

    if parsed.get("scheme") == "http" and credential_lure:
        details = config["signals"]["http_credential_lure"]
        scored.append({
            "name": "http_credential_lure",
            "evidence": {"scheme": "http", "credential_lure_detected": True},
            "weight": float(details["weight"]),
            "category": details["category"],
            "strong": False,
            "exclusive_group": None,
        })

    category_scores, total = {}, 0.0
    for category, cap in config["categories"].items():
        entries = [s for s in scored if s["category"] == category]
        exclusive, ordinary = {}, []
        for signal in entries:
            group = signal["exclusive_group"]
            if group:
                if group not in exclusive or signal["weight"] > exclusive[group]["weight"]:
                    exclusive[group] = signal
            else:
                ordinary.append(signal)
        effective = sorted(ordinary + list(exclusive.values()), key=lambda x: x["weight"], reverse=True)
        raw_subtotal = effective[0]["weight"] + 0.5 * sum(x["weight"] for x in effective[1:]) if effective else 0.0
        subtotal = min(float(cap), raw_subtotal)
        total += subtotal
        category_scores[category] = {
            "raw_subtotal": round(raw_subtotal, 2),
            "score": round(subtotal, 2),
            "cap": cap,
            "capped": raw_subtotal > cap,
            "signals": [{"name": x["name"], "weight": x["weight"], "evidence": x["evidence"]} for x in effective],
        }

    score = min(100, int(round(total)))
    names = {s["name"] for s in scored}

    # A signal explicitly marked strong in risk_weights.json must not end
    # with a reassuring or merely Low Risk verdict. Keep this rule generic
    # so configuration and classification cannot silently disagree.
    strong_signals = [signal for signal in scored if signal["strong"]]
    if strong_signals:
        score = max(score, 25)

    if "credential_lure" in names:
        score = max(score, 25)

    base_classification = classify_score(score)
    coverage = get_analysis_coverage(parsed, module_results)
    strong_evidence = any(s["strong"] for s in scored)
    tls_incomplete = "tls" in coverage["missing_modules"]

    # On HTTPS URLs, missing TLS evidence must not produce a reassuring
    # verdict. Preserve Suspicious/High Risk when independent evidence
    # already supports those classifications; otherwise use Inconclusive.
    if (
        score < 25
        and not strong_evidence
        and (tls_incomplete or coverage["coverage_percent"] < 50)
    ):
        classification = "Inconclusive"
    else:
        classification = base_classification

    actions = {
        "High Risk": "Do not open the link or enter credentials. Verify through the organization's official app or a manually typed official address.",
        "Suspicious": "Avoid interacting with this link. Independently verify the sender and destination.",
        "Low Risk": "Proceed cautiously. Check the domain and context before sharing information.",
        "No Strong Warning Signs": "No strong warning signs were detected. Still verify the domain and context before entering sensitive information.",
        "Inconclusive": "Treat this URL as unverified. Retry the analysis later or verify it through an independent trusted channel.",
    }
    return {
        "scoring_version": config["scoring_version"],
        "risk_score": score,
        "classification": classification,
        "analysis_coverage": coverage,
        "category_scores": category_scores,
        "detected_signals": scored,
        "suppressed_weak_lexical_signals": suppressed,
        "official_domain_match": official_match,
        "recommended_action": actions[classification],
        "defanged_url": defang_url(parsed.get("normalized_url", parsed.get("original_url", ""))),
        "disclaimer": "This is a rule-based assessment, not a guarantee. A low score does not prove that a URL is safe.",
    }
