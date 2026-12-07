import json
import ipaddress
import re
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit

import idna
import tldextract
from rapidfuzz.distance import DamerauLevenshtein


BASE_DIR = Path(__file__).resolve().parent.parent
BRANDS_PATH = BASE_DIR / "data" / "indian_brands.json"

# Use the bundled Public Suffix List. This avoids downloading it at runtime.
EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=None,
    include_psl_private_domains=True
)

FILLER_WORDS = {
    "www", "login", "secure", "verify", "account",
    "update", "online", "support", "service", "bank"
}

# Convert common digit substitutions back into possible letters.
# "1" is ambiguous, so both candidates are generated.
DIGIT_REPLACEMENTS = {
    "0": ["o"],
    "1": ["i", "l"],
    "3": ["e"],
    "4": ["a"],
    "5": ["s"],
    "7": ["t"],
    "8": ["b"]
}

# A small, deliberately limited confusable map.
# This is not a complete Unicode confusables database.
CONFUSABLES = {
    "а": "a",  # Cyrillic
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "х": "x",
    "і": "i",
    "ј": "j",
    "у": "y",
    "Α": "a",  # Greek
    "Β": "b",
    "Ε": "e",
    "Ι": "i",
    "Κ": "k",
    "Μ": "m",
    "Ν": "n",
    "Ο": "o",
    "Ρ": "p",
    "Τ": "t",
    "Χ": "x"
}

SIMILARITY_TYPES = {
    "exact_token",
    "digit_substitution",
    "unicode_confusable",
    "mixed_script",
    "damerau_levenshtein",
    "combosquatting",
    "tld_swap",
    "dropped_dot"
}


def load_brands():
    """Load the brand database."""
    with open(BRANDS_PATH, "r", encoding="utf-8") as file:
        brands = json.load(file)

    return brands


def get_hostname(url_or_parsed):
    """
    Accept either a URL string or a parsed URL dictionary.

    When a dictionary is supplied, common hostname keys are supported.
    The actual hostname is parsed again to avoid trusting userinfo.
    """
    if isinstance(url_or_parsed, dict):
        candidate = (
            url_or_parsed.get("hostname")
            or url_or_parsed.get("host")
            or url_or_parsed.get("netloc")
            or url_or_parsed.get("url")
        )
        if not candidate:
            raise ValueError("Parsed URL does not contain a hostname.")
    elif isinstance(url_or_parsed, str):
        candidate = url_or_parsed
    else:
        raise TypeError("Expected a URL string or parsed URL dictionary.")

    candidate = candidate.strip()

    if "://" not in candidate:
        candidate = "https://" + candidate

    parsed = urlsplit(candidate)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Could not extract hostname from URL.")

    return hostname.rstrip(".").lower()


def decode_hostname(hostname):
    """Decode IDN/punycode labels into Unicode for inspection."""
    decoded_labels = []

    for label in hostname.split("."):
        try:
            if label.startswith("xn--"):
                decoded_labels.append(
                    idna.decode(label.encode("ascii"))
                )
            else:
                decoded_labels.append(label)
        except (idna.IDNAError, UnicodeError):
            decoded_labels.append(label)

    return ".".join(decoded_labels)


def to_ascii_confusable(text):
    """Map selected Unicode confusables to ASCII."""
    return "".join(CONFUSABLES.get(char, char) for char in text).lower()


def get_scripts(label):
    """Return the scripts represented in a label."""
    scripts = set()

    for char in label:
        if not char.isalpha():
            continue

        name = unicodedata.name(char, "")

        if "LATIN" in name:
            scripts.add("LATIN")
        elif "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        else:
            scripts.add(name.split(" ")[0] if name else "OTHER")

    return scripts


def normalize_domain(domain):
    """Convert a domain to lowercase ASCII/punycode form."""
    domain = domain.strip().rstrip(".").lower()

    try:
        return idna.encode(domain).decode("ascii")
    except idna.IDNAError:
        return domain


def registered_domain(hostname):
    """Return the registered domain using the bundled suffix list."""
    extracted = EXTRACTOR(hostname)

    if not extracted.domain or not extracted.suffix:
        return None, None

    return extracted.domain.lower(), (
        extracted.domain + "." + extracted.suffix
    ).lower()


def edit_distance_threshold(alias):
    """Use stricter edit-distance limits for short brand names."""
    length = len(alias)

    if length <= 4:
        return 0
    if length <= 8:
        return 1
    return 2


def generate_digit_candidates(token):
    """Generate possible normalised versions of digit-containing tokens."""
    candidates = {token}

    for digit, replacements in DIGIT_REPLACEMENTS.items():
        updated = set()

        for candidate in candidates:
            if digit not in candidate:
                updated.add(candidate)
                continue

            for replacement in replacements:
                updated.add(candidate.replace(digit, replacement))

        candidates = updated

    return candidates


def split_label(label):
    """
    Split labels on hyphens and underscores.

    Preserve the complete token containing digits so that
    digit substitutions such as amaz0n can be detected.

    Also generate additional tokens split at digit boundaries.
    """
    pieces = []

    chunks = re.split(r"[-_]+", label.lower())

    for chunk in chunks:
        if not chunk:
            continue

        # Preserve the original token, including digits.
        if chunk not in FILLER_WORDS:
            pieces.append(chunk)

        # Also generate digit-boundary tokens.
        digit_parts = re.split(
            r"(?<=\d)(?=[a-z])|(?<=[a-z])(?=\d)",
            chunk
        )

        for part in digit_parts:
            if part and part not in FILLER_WORDS:
                pieces.append(part)

    return list(dict.fromkeys(pieces))


def get_label_candidates(label, location):
    """
    Generate hostname tokens for brand comparison.

    Remove known filler words from the beginning and end
    of concatenated labels.

    Avoid arbitrary sliding windows because they cause
    false positives inside unrelated words.
    """
    candidates = []

    for token in split_label(label):

        candidates.append((token, location))

        # Handle concatenated labels such as:
        # gooogleloginsecure -> gooogle

        cleaned = token

        changed = True

        while changed:
            changed = False

            for filler in sorted(
                FILLER_WORDS,
                key=len,
                reverse=True
            ):

                if cleaned.startswith(filler) and len(cleaned) > len(filler):
                    cleaned = cleaned[len(filler):]
                    changed = True

                if cleaned.endswith(filler) and len(cleaned) > len(filler):
                    cleaned = cleaned[:-len(filler)]
                    changed = True

        if cleaned and cleaned != token:
            candidates.append((cleaned, location))

    return list(dict.fromkeys(candidates))


def is_ip_address(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def make_match(brand, alias, token, location, similarity_type, extra=None):
    evidence = {
        "matched_token": token,
        "matched_alias": alias,
        "found_in": location,
        "similarity_type": similarity_type
    }

    if extra:
        evidence.update(extra)

    return {
        "brand": brand["name"],
        "category": brand.get("category", "unknown"),
        "similarity_type": similarity_type,
        "evidence": evidence,
        "weight": None
    }


def validate_brand_database(brands):
    """
    Validate domain format and duplicate aliases.

    An official/related domain must itself be a registered domain,
    not a URL, path, or subdomain.
    """
    seen_aliases = {}

    for brand in brands:
        for alias in brand.get("aliases", []):
            if alias != alias.lower():
                raise ValueError(
                    f"Alias must be lowercase: {alias}"
                )

            if alias in seen_aliases:
                raise ValueError(
                    f"Duplicate alias '{alias}' in "
                    f"{seen_aliases[alias]} and {brand['name']}"
                )

            seen_aliases[alias] = brand["name"]

        for field in ("official_domains", "related_domains"):
            for domain in brand.get(field, []):
                if "://" in domain or "/" in domain:
                    raise ValueError(
                        f"Invalid domain entry '{domain}' in {brand['name']}"
                    )

                normalised = normalize_domain(domain)
                extracted = EXTRACTOR(normalised)

                if not extracted.domain or not extracted.suffix:
                    raise ValueError(
                        f"Not a registered domain: {domain}"
                    )

                expected = (
                    extracted.domain + "." + extracted.suffix
                ).lower()

                if normalised != expected:
                    raise ValueError(
                        f"'{domain}' is not a registered-domain entry. "
                        f"Use '{expected}' instead."
                    )

    return True


def analyze_brand(url_or_parsed):
    """
    Analyse a URL for possible brand impersonation.

    This function returns signals, not a final safe/malicious verdict.
    """
    hostname = get_hostname(url_or_parsed)

    if is_ip_address(hostname):
        return {
            "hostname": hostname,
            "status": "skipped_ip_address",
            "matches": [],
            "no_brand_detected": False
        }

    ascii_hostname = normalize_domain(hostname)
    unicode_hostname = decode_hostname(ascii_hostname)

    domain_label, reg_domain = registered_domain(ascii_hostname)

    labels = ascii_hostname.split(".")

    # Brand inspection should still work for syntactically valid hosts
    # using an unknown/private test suffix (for example .example).
    # Without a recognised public suffix, inspect the penultimate label
    # as the likely registrable label, but do not claim a registered domain.
    if not domain_label:
        domain_label = labels[-2] if len(labels) >= 2 else labels[0]

    brands = load_brands()
    validate_brand_database(brands)

    # Official and related domains are checked only when a registered
    # domain can be established, and by exact equality.
    if reg_domain:
        for brand in brands:
            allowed_domains = {
                normalize_domain(domain)
                for domain in (
                    brand.get("official_domains", [])
                    + brand.get("related_domains", [])
                )
            }

            if reg_domain in allowed_domains:
                return {
                    "hostname": hostname,
                    "registered_domain": reg_domain,
                    "status": "allowlisted_domain_match",
                    "matches": [],
                    "allowlisted_brand": brand["name"],
                    "no_brand_detected": False
                }

    unicode_labels = unicode_hostname.split(".")

    candidates = []

    # Registered-domain label is the primary location.
    candidates.extend(
        get_label_candidates(domain_label, "registered_domain")
    )

    # Check subdomain labels separately.
    for label in labels[:-2]:
        candidates.extend(get_label_candidates(label, "subdomain"))

    # Check Unicode labels for confusables and mixed scripts.
    unicode_domain_label = unicode_labels[-2] if len(unicode_labels) >= 2 else ""

    matches = []
    seen = set()

    for brand in brands:
        for alias in brand.get("aliases", []):
            alias = alias.lower()

            # Exact TLD swap: the registered label equals the brand,
            # but the registered domain is not on its allow-list.
            if domain_label == alias:
                match = make_match(
                    brand, alias, domain_label, "registered_domain",
                    "tld_swap",
                    {"registered_domain": reg_domain}
                )
                key = (brand["name"], alias, "tld_swap", "registered_domain")
                if key not in seen:
                    matches.append(match)
                    seen.add(key)
                continue

            for token, location in candidates:
                # Cascade 1: exact token match.
                if token == alias:
                    similarity_type = (
                        "combosquatting"
                        if location == "registered_domain"
                        and domain_label != alias
                        else "exact_token"
                    )

                    match = make_match(
                        brand, alias, token, location, similarity_type
                    )
                    key = (brand["name"], alias, similarity_type, location)
                    if key not in seen:
                        matches.append(match)
                        seen.add(key)
                    continue

                # Cascade 2: digit substitution.
                digit_candidates = generate_digit_candidates(token)
                if alias in digit_candidates and token != alias:
                    match = make_match(
                        brand, alias, token, location,
                        "digit_substitution"
                    )
                    key = (
                        brand["name"], alias,
                        "digit_substitution", location
                    )
                    if key not in seen:
                        matches.append(match)
                        seen.add(key)
                    continue

                # Cascade 3: Damerau-Levenshtein.
                threshold = edit_distance_threshold(alias)

                if threshold:
                    distance = DamerauLevenshtein.distance(token, alias)

                    if 0 < distance <= threshold:
                        match = make_match(
                            brand, alias, token, location,
                            "damerau_levenshtein",
                            {"edit_distance": distance}
                        )
                        key = (
                            brand["name"], alias,
                            "damerau_levenshtein", location
                        )
                        if key not in seen:
                            matches.append(match)
                            seen.add(key)

            # Unicode confusable comparison.
            normalised_unicode = to_ascii_confusable(
                unicode_domain_label
            )

            if normalised_unicode == alias and unicode_domain_label != alias:
                match = make_match(
                    brand, alias, unicode_domain_label,
                    "registered_domain", "unicode_confusable"
                )
                key = (
                    brand["name"], alias,
                    "unicode_confusable", "registered_domain"
                )
                if key not in seen:
                    matches.append(match)
                    seen.add(key)

        # Mixed-script labels are a separate signal.
        for label in unicode_labels:
            scripts = get_scripts(label)

            if len(scripts) > 1:
                match = make_match(
                    brand,
                    brand.get("aliases", [""])[0],
                    label,
                    "hostname",
                    "mixed_script",
                    {"scripts": sorted(scripts)}
                )
                key = (
                    brand["name"], label,
                    "mixed_script", "hostname"
                )
                if key not in seen:
                    matches.append(match)
                    seen.add(key)

    # Detect a common dropped-dot pattern such as wwwsbi.co.in.
    for brand in brands:
        for alias in brand.get("aliases", []):
            if domain_label == "www" + alias:
                match = make_match(
                    brand, alias, domain_label,
                    "registered_domain", "dropped_dot"
                )
                key = (
                    brand["name"], alias,
                    "dropped_dot", "registered_domain"
                )
                if key not in seen:
                    matches.append(match)
                    seen.add(key)

    return {
        "hostname": hostname,
        "registered_domain": reg_domain,
        "status": "matches_found" if matches else "no_brand_detected",
        "matches": matches,
        "no_brand_detected": len(matches) == 0
    }