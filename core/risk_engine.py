import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

CONFIG_PATH = ROOT / "config" / "risk_weights.json"


CLASSIFICATION_THRESHOLDS = [
    (50, "HIGH RISK"),
    (25, "SUSPICIOUS"),
    (10, "LOW RISK"),
    (0, "NO STRONG WARNING SIGNS")
]


# Signal names used by earlier scanner versions are mapped here.
# This avoids requiring changes to your existing scanner files.
SIGNAL_ALIASES = {
    "recent_domain_registration": "recent_domain_registration",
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
    "shortened_url": "url_shortener"
}


def load_config():

    with open(CONFIG_PATH, "r", encoding="utf-8") as file:
        config = json.load(file)

    categories = config.get("categories")
    signals = config.get("signals")

    if not isinstance(categories, dict):
        raise ValueError("Invalid categories configuration.")

    if not isinstance(signals, dict):
        raise ValueError("Invalid signals configuration.")

    if not categories or not signals:
        raise ValueError("Risk configuration cannot be empty.")

    allowed_categories = set(categories)

    for category, cap in categories.items():

        if (
            not isinstance(cap, (int, float))
            or isinstance(cap, bool)
            or cap < 0
        ):
            raise ValueError(
                f"Invalid category cap: {category}"
            )

    if sum(categories.values()) != 100:
        raise ValueError(
            "Category caps must add up to exactly 100."
        )

    for name, details in signals.items():

        if not isinstance(details, dict):
            raise ValueError(
                f"Invalid signal configuration: {name}"
            )

        weight = details.get("weight")

        if (
            not isinstance(weight, (int, float))
            or isinstance(weight, bool)
            or weight < 0
        ):
            raise ValueError(
                f"Invalid weight for signal: {name}"
            )

        if details.get("category") not in allowed_categories:
            raise ValueError(
                f"Unknown category for signal: {name}"
            )

        if not isinstance(details.get("strong", False), bool):
            raise ValueError(
                f"Invalid strong flag for signal: {name}"
            )

    return config


def normalize_signal_name(name):

    return SIGNAL_ALIASES.get(name, name)


def make_evidence_dict(evidence):

    if isinstance(evidence, dict):
        return evidence

    if evidence is None:
        return {}

    return {
        "detail": str(evidence)
    }


def collect_signals(module_results):

    collected = []

    for module_name in ("lexical", "domain", "tls"):

        result = module_results.get(module_name) or {}

        signals = result.get("signals", []) or []

        for signal in signals:

            if not isinstance(signal, dict):
                continue

            name = signal.get("name")

            if not name:
                continue

            collected.append({
                "name": normalize_signal_name(name),
                "evidence": make_evidence_dict(
                    signal.get("evidence")
                )
            })

    # Brand matches are combined into ONE impersonation signal.
    # Homoglyph, substitution and edit-distance details remain
    # inside the evidence rather than receiving separate weights.

    brand_result = module_results.get("brand") or {}

    matches = brand_result.get("matches", []) or []

    if matches:

        brand_evidence = []

        for match in matches:

            brand_evidence.append({
                "brand": match.get("brand"),
                "similarity_type": match.get("similarity_type"),
                "evidence": make_evidence_dict(
                    match.get("evidence")
                )
            })

        collected.append({
            "name": "possible_brand_impersonation",
            "evidence": {
                "matches": brand_evidence,
                "techniques": sorted({
                    str(match.get("similarity_type", "unknown"))
                    for match in matches
                })
            }
        })

    return collected


def deduplicate_signals(signals):

    unique = {}
    result = []

    for signal in signals:

        key = (
            signal["name"],
            json.dumps(
                signal["evidence"],
                sort_keys=True,
                default=str
            )
        )

        if key not in unique:
            unique[key] = True
            result.append(signal)

    return result


def get_analysis_coverage(parsed, module_results):

    applicable = [
        "lexical",
        "brand",
        "domain"
    ]

    if parsed.get("scheme") == "https":
        applicable.append("tls")

    completed = []
    missing = {}

    for module in applicable:

        result = module_results.get(module)

        if not isinstance(result, dict):

            missing[module] = module_results.get(
                module + "_error",
                "Module did not complete."
            )

            continue

        if module == "domain":

            dns_statuses = (
                result.get("dns", {}).get("statuses", {})
            )

            rdap_status = (
                result.get("rdap", {}).get("status")
            )

            dns_completed = any(
                status not in (
                    None,
                    "offline",
                    "not_run"
                )
                for status in dns_statuses.values()
            )

            rdap_completed = rdap_status not in (
                None,
                "offline",
                "not_run"
            )

            if not (dns_completed or rdap_completed):

                missing[module] = (
                    "DNS and RDAP did not complete."
                )

                continue

        if module == "tls":

            if result.get("status") in (
                "skipped",
                "not_run"
            ):

                missing[module] = result.get(
                    "reason",
                    "TLS analysis did not complete."
                )

                continue

        completed.append(module)

    percentage = round(
        (len(completed) / len(applicable)) * 100
    ) if applicable else 100

    return {
        "applicable_modules": applicable,
        "completed_modules": completed,
        "missing_modules": missing,
        "coverage_percent": percentage
    }


def classify_score(score):

    for threshold, label in CLASSIFICATION_THRESHOLDS:

        if score >= threshold:
            return label

    return "NO STRONG WARNING SIGNS"


def detect_credential_lure(lexical_result):

    features = lexical_result.get("features", {})

    keywords = features.get("matched_keywords", {})

    text = json.dumps(
        keywords,
        ensure_ascii=False
    ).lower()

    lure_words = [
        "login",
        "log in",
        "signin",
        "sign in",
        "kyc",
        "verify",
        "verification",
        "account",
        "password",
        "bank"
    ]

    return any(word in text for word in lure_words)


def defang_url(url):

    return (
        str(url)
        .replace("://", "[://]")
        .replace(".", "[.]")
    )


def score_url(parsed, module_results):

    config = load_config()

    raw_signals = collect_signals(module_results)

    raw_signals = deduplicate_signals(raw_signals)

    unknown = sorted({
        signal["name"]
        for signal in raw_signals
        if signal["name"] not in config["signals"]
    })

    if unknown:

        raise ValueError(
            "Signals missing from risk_weights.json: "
            + ", ".join(unknown)
        )

    brand_result = module_results.get("brand") or {}

    official_domain = (
        brand_result.get("status")
        == "allowlisted_domain_match"
    )

    scored_signals = []

    suppressed_signals = []

    for signal in raw_signals:

        name = signal["name"]

        details = config["signals"][name]

        # Known official domains suppress weak lexical indicators.
        # Strong indicators are retained.
        if (
            official_domain
            and details["category"] == "lexical"
            and not details.get("strong", False)
        ):

            suppressed_signals.append(signal)

            continue

        scored_signals.append({
            "name": name,
            "evidence": signal["evidence"],
            "weight": float(details["weight"]),
            "category": details["category"],
            "strong": details.get("strong", False),
            "exclusive_group": details.get(
                "exclusive_group"
            )
        })

    lexical_result = module_results.get("lexical") or {}

    credential_lure = detect_credential_lure(
        lexical_result
    )

    # HTTP receives a small warning only when credential-related
    # keywords are also present.
    if (
        parsed.get("scheme") == "http"
        and credential_lure
    ):

        details = config["signals"]["http_credential_lure"]

        scored_signals.append({
            "name": "http_credential_lure",
            "evidence": {
                "scheme": "http",
                "credential_lure_detected": True
            },
            "weight": float(details["weight"]),
            "category": details["category"],
            "strong": False,
            "exclusive_group": None
        })

    category_scores = {}

    total_score = 0.0

    for category, cap in config["categories"].items():

        category_signals = [
            signal
            for signal in scored_signals
            if signal["category"] == category
        ]

        # Mutually exclusive groups retain only the strongest
        # signal in that group.
        exclusive = {}

        ordinary = []

        for signal in category_signals:

            group = signal["exclusive_group"]

            if group:

                current = exclusive.get(group)

                if (
                    current is None
                    or signal["weight"] > current["weight"]
                ):

                    exclusive[group] = signal

            else:

                ordinary.append(signal)

        effective = ordinary + list(exclusive.values())

        effective.sort(
            key=lambda item: item["weight"],
            reverse=True
        )

        raw_score = 0.0

        if effective:

            raw_score = (
                effective[0]["weight"]
                + 0.5 * sum(
                    signal["weight"]
                    for signal in effective[1:]
                )
            )

        final_category_score = min(
            float(cap),
            raw_score
        )

        total_score += final_category_score

        category_scores[category] = {
            "raw_subtotal": round(raw_score, 2),
            "score": round(final_category_score, 2),
            "cap": cap,
            "capped": raw_score > cap,
            "signals": [
                {
                    "name": signal["name"],
                    "weight": signal["weight"],
                    "evidence": signal["evidence"]
                }
                for signal in effective
            ]
        }

    risk_score = min(
        100,
        int(round(total_score))
    )

    # Combination rule:
    # Brand impersonation + credential lure must reach at least
    # the SUSPICIOUS threshold.
    brand_detected = any(
        signal["name"] == "possible_brand_impersonation"
        for signal in scored_signals
    )

    if brand_detected and credential_lure:

        risk_score = max(risk_score, 25)

    base_classification = classify_score(risk_score)

    coverage = get_analysis_coverage(
        parsed,
        module_results
    )

    strong_evidence = any(
        signal["strong"]
        for signal in scored_signals
    )

    # High scores and strong evidence must not be hidden by
    # unavailable optional services.
    if (
        coverage["coverage_percent"] < 50
        and risk_score < 25
        and not strong_evidence
    ):

        classification = "INCONCLUSIVE"

    else:

        classification = base_classification

    recommendations = {

        "HIGH RISK": (
            "Do not open the link or enter credentials. "
            "Verify through the organization's official app "
            "or a manually typed official address."
        ),

        "SUSPICIOUS": (
            "Avoid interacting with this link. "
            "Independently verify the sender and destination."
        ),

        "LOW RISK": (
            "Proceed cautiously. Check the domain and context "
            "before sharing information."
        ),

        "NO STRONG WARNING SIGNS": (
            "No strong warning signs were detected. "
            "Still verify the domain and context before "
            "entering sensitive information."
        ),

        "INCONCLUSIVE": (
            "Treat this URL as unverified. Retry the analysis "
            "later or verify it through an independent trusted channel."
        )
    }

    return {

        "scoring_version": config["scoring_version"],

        "risk_score": risk_score,

        "classification": classification,

        "analysis_coverage": coverage,

        "category_scores": category_scores,

        "detected_signals": scored_signals,

        "suppressed_weak_lexical_signals": suppressed_signals,

        "official_domain_match": official_domain,

        "recommended_action": recommendations[classification],

        "defanged_url": defang_url(
            parsed.get(
                "normalized_url",
                parsed.get("original_url", "")
            )
        ),

        "disclaimer": (
            "This is a rule-based assessment, not a guarantee. "
            "A low score does not prove that a URL is safe."
        )
    }