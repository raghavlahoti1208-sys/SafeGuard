import json
import ipaddress
import time

from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import quote

import dns.resolver
import dns.exception

import requests
import tldextract


# ==================================================
# CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent.parent

CONFIG_PATH = BASE_DIR / "data" / "domain_age_config.json"

CACHE_DIR = Path.home() / ".cache" / "safeguard"

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

BOOTSTRAP_CACHE = CACHE_DIR / "rdap_dns.json"

RDAP_CACHE_DIR = CACHE_DIR / "rdap"

DNS_TIMEOUT = 3
DNS_LIFETIME = 5

HTTP_TIMEOUT = 8

RETRY_DELAYS = (1, 2)

USER_AGENT = "SafeGuard-URL-Scanner/1.0"


# Include private suffixes such as pages.dev
EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=None,
    include_psl_private_domains=True
)


# ==================================================
# CONFIGURATION LOADER
# ==================================================

def load_config():

    with open(CONFIG_PATH, "r", encoding="utf-8") as file:

        return json.load(file)


# ==================================================
# HOSTNAME NORMALIZATION
# ==================================================

def normalize_hostname(hostname):

    hostname = hostname.strip().rstrip(".").lower()

    try:

        return hostname.encode("idna").decode("ascii")

    except UnicodeError:

        raise ValueError("Invalid internationalized hostname")


# ==================================================
# DOMAIN EXTRACTION
# ==================================================

def extract_domain_information(hostname):

    hostname = normalize_hostname(hostname)

    try:

        ipaddress.ip_address(hostname)

        return {
            "hostname": hostname,
            "registered_domain": None,
            "is_ip": True,
            "is_private_suffix": False
        }

    except ValueError:

        pass

    extracted = EXTRACTOR(hostname)

    if not extracted.domain or not extracted.suffix:

        return {
            "hostname": hostname,
            "registered_domain": None,
            "is_ip": False,
            "is_private_suffix": False
        }

    registered_domain = (
        f"{extracted.domain}.{extracted.suffix}"
    )

    return {
        "hostname": hostname,
        "registered_domain": registered_domain,
        "is_ip": False,
        "is_private_suffix": extracted.is_private
    }


# ==================================================
# DNS ANALYSIS
# ==================================================

def create_resolver():

    resolver = dns.resolver.Resolver()

    resolver.timeout = DNS_TIMEOUT

    resolver.lifetime = DNS_LIFETIME

    return resolver


def query_dns_record(resolver, hostname, record_type):

    result = {
        "status": None,
        "records": [],
        "ttl_seconds": None
    }

    try:

        answer = resolver.resolve(
            hostname,
            record_type
        )

        result["status"] = "ok"

        if answer.rrset:

            result["ttl_seconds"] = answer.rrset.ttl

        for record in answer:

            if record_type == "TXT":

                value = b"".join(record.strings).decode(
                    "utf-8",
                    errors="replace"
                )

            else:

                value = record.to_text()

            result["records"].append(value)

    except dns.resolver.NXDOMAIN:

        result["status"] = "nxdomain"

    except dns.resolver.NoAnswer:

        result["status"] = "no_answer"

    except dns.resolver.NoNameservers:

        result["status"] = "no_nameservers"

    except dns.exception.Timeout:

        result["status"] = "timeout"

    except dns.exception.DNSException:

        result["status"] = "dns_error"

    return result


def analyze_dns(hostname, registered_domain, offline=False):

    record_types = {
        "A": hostname,
        "AAAA": hostname,
        "CNAME": hostname,
        "MX": registered_domain,
        "NS": registered_domain,
        "TXT": registered_domain
    }

    output = {
        "records": {},
        "resolver_used": [],
        "ip_analysis": []
    }

    if offline:

        output["statuses"] = {
            record: "offline"
            for record in record_types
        }

        return output

    resolver = create_resolver()

    output["resolver_used"] = list(resolver.nameservers)

    for record_type, query_name in record_types.items():

        result = query_dns_record(
            resolver,
            query_name,
            record_type
        )

        output["records"][record_type] = result

    # Inspect resolved IP addresses.

    addresses = (
        output["records"]["A"]["records"]
        +
        output["records"]["AAAA"]["records"]
    )

    for address in addresses:

        try:

            ip = ipaddress.ip_address(address)

            output["ip_analysis"].append({

                "address": address,

                "is_private": ip.is_private,

                "is_loopback": ip.is_loopback,

                "is_reserved": ip.is_reserved,

                "is_global": ip.is_global

            })

        except ValueError:

            continue

    output["statuses"] = {

        record: data["status"]

        for record, data in output["records"].items()

    }

    return output


# ==================================================
# RDAP BOOTSTRAP CACHE
# ==================================================

def load_bootstrap(offline=False):

    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    config = load_config()

    cache_days = config["cache_settings"]["bootstrap_cache_days"]

    # Check whether a cached bootstrap file exists.

    if BOOTSTRAP_CACHE.exists():

        age = (
            datetime.now(timezone.utc)
            -
            datetime.fromtimestamp(
                BOOTSTRAP_CACHE.stat().st_mtime,
                timezone.utc
            )
        )

        # Offline mode can use even an older cached file.
        # Online mode uses the cache only if it is fresh.

        if offline or age < timedelta(days=cache_days):

            try:

                with open(
                    BOOTSTRAP_CACHE,
                    "r",
                    encoding="utf-8"
                ) as file:

                    return json.load(file)

            except (OSError, ValueError):

                pass

    # Never download anything in offline mode.

    if offline:

        return None

    # Download fresh IANA bootstrap data.

    try:

        response = requests.get(
            BOOTSTRAP_URL,
            timeout=HTTP_TIMEOUT,
            headers={"User-Agent": USER_AGENT}
        )

        response.raise_for_status()

        data = response.json()

        if not isinstance(data.get("services"), list):

            return None

        with open(
            BOOTSTRAP_CACHE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(data, file)

        return data

    except (
        requests.RequestException,
        ValueError,
        OSError
    ):

        # If downloading fails, try the older cache.

        if BOOTSTRAP_CACHE.exists():

            try:

                with open(
                    BOOTSTRAP_CACHE,
                    "r",
                    encoding="utf-8"
                ) as file:

                    return json.load(file)

            except (OSError, ValueError):

                return None

        return None


# ==================================================
# RDAP SERVER DISCOVERY
# ==================================================

def find_rdap_server(domain, bootstrap):

    if not bootstrap:

        return None

    labels = domain.lower().split(".")

    candidates = []

    for suffix_length in range(1, len(labels) + 1):

        suffix = ".".join(labels[-suffix_length:])

        candidates.append(suffix)

    candidates.sort(
        key=lambda item: item.count("."),
        reverse=True
    )

    for entry in bootstrap.get("services", []):

        if len(entry) != 2:

            continue

        suffixes, servers = entry

        if not servers:

            continue

        for suffix in candidates:

            if suffix in suffixes:

                # Only use HTTPS endpoints from IANA.

                for server in servers:

                    if (
                        isinstance(server, str)
                        and server.startswith("https://")
                    ):

                        return server.rstrip("/") + "/"

                return None

    return None


# ==================================================
# RDAP CACHE
# ==================================================

def get_cached_rdap(domain):

    cache_file = RDAP_CACHE_DIR / f"{domain}.json"

    config = load_config()

    cache_hours = config["cache_settings"]["rdap_cache_hours"]

    if not cache_file.exists():

        return None

    age = (
        datetime.now(timezone.utc)
        -
        datetime.fromtimestamp(
            cache_file.stat().st_mtime,
            timezone.utc
        )
    )

    if age > timedelta(hours=cache_hours):

        return None

    try:

        with open(
            cache_file,
            "r",
            encoding="utf-8"
        ) as file:

            return json.load(file)

    except (OSError, ValueError):

        return None


def save_rdap_cache(domain, data):

    RDAP_CACHE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    cache_file = RDAP_CACHE_DIR / f"{domain}.json"

    with open(
        cache_file,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(data, file, indent=4)


# ==================================================
# RDAP RESPONSE EXTRACTION
# ==================================================

def extract_rdap_information(data):

    registration_date = None

    expiration_date = None

    updated_date = None

    for event in data.get("events", []):

        action = event.get("eventAction")

        event_date = event.get("eventDate")

        if action == "registration":

            registration_date = event_date

        elif action == "expiration":

            expiration_date = event_date

        elif action == "last changed":

            updated_date = event_date

    # Extract registrar information only.
    # Never store registrant names or email addresses.

    registrar = None

    for entity in data.get("entities", []):

        if "registrar" not in entity.get("roles", []):

            continue

        vcard = entity.get("vcardArray", [])

        if len(vcard) != 2:

            continue

        for property_data in vcard[1]:

            if (
                len(property_data) >= 4
                and property_data[0] == "org"
            ):

                registrar = property_data[3]

                break

        if registrar:

            break

    return {

        "domain": data.get("ldhName"),

        "registrar": registrar,

        "registration_date": registration_date,

        "expiration_date": expiration_date,

        "updated_date": updated_date,

        "status": data.get("status", [])

    }


# ==================================================
# RDAP LOOKUP
# ==================================================

def analyze_rdap(domain, offline=False):

    if offline:

        return {
            "status": "offline",
            "information": None
        }

    # Check domain cache first.

    cached = get_cached_rdap(domain)

    if cached is not None:

        return {
            "status": "cached",
            "information": cached
        }

    bootstrap = load_bootstrap()

    if bootstrap is None:

        return {
            "status": "bootstrap_unavailable",
            "information": None
        }

    server = find_rdap_server(
        domain,
        bootstrap
    )

    if server is None:

        return {
            "status": "not_supported",
            "information": None
        }

    rdap_url = (
        server
        +
        "domain/"
        +
        quote(domain, safe=".-")
    )

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/rdap+json, application/json"
    }

    for attempt, delay in enumerate(
        (0,) + RETRY_DELAYS
    ):

        if delay:

            time.sleep(delay)

        try:

            # This contacts the RDAP server only.
            # It NEVER fetches the website being scanned.

            response = requests.get(
                rdap_url,
                headers=headers,
                timeout=HTTP_TIMEOUT,
                allow_redirects=False
            )

            if response.status_code == 404:

                return {
                    "status": "not_found",
                    "information": None
                }

            if response.status_code == 429:

                if attempt < len(RETRY_DELAYS):

                    continue

                return {
                    "status": "rate_limited",
                    "information": None
                }

            if response.status_code >= 500:

                if attempt < len(RETRY_DELAYS):

                    continue

                return {
                    "status": "server_error",
                    "information": None
                }

            response.raise_for_status()

            data = response.json()

            if not isinstance(data, dict):

                return {
                    "status": "invalid_response",
                    "information": None
                }

            information = extract_rdap_information(data)

            save_rdap_cache(
                domain,
                information
            )

            return {
                "status": "ok",
                "information": information
            }

        except requests.Timeout:

            if attempt < len(RETRY_DELAYS):

                continue

            return {
                "status": "timeout",
                "information": None
            }

        except requests.HTTPError:

            return {
                "status": "http_error",
                "information": None
            }

        except requests.RequestException:

            if attempt < len(RETRY_DELAYS):

                continue

            return {
                "status": "network_error",
                "information": None
            }

        except ValueError:

            return {
                "status": "invalid_response",
                "information": None
            }

    return {
        "status": "error",
        "information": None
    }


# ==================================================
# DOMAIN AGE CALCULATION
# ==================================================

def calculate_domain_age(registration_date):

    if not registration_date:

        return None

    try:

        registered = datetime.fromisoformat(
            registration_date.replace("Z", "+00:00")
        )

        if registered.tzinfo is None:

            registered = registered.replace(
                tzinfo=timezone.utc
            )

        now = datetime.now(timezone.utc)

        age = now - registered.astimezone(timezone.utc)

        if age.total_seconds() < 0:

            return None

        return age.days

    except (ValueError, TypeError):

        return None


def classify_domain_age(age_days):

    if age_days is None:

        return "unavailable"

    config = load_config()

    for tier in config["age_tiers"]:

        maximum = tier["max_days"]

        if maximum is None or age_days < maximum:

            return tier["name"]

    return "established"


# ==================================================
# DOMAIN SIGNAL GENERATION
# ==================================================

def generate_domain_signals(
    domain_age_days,
    age_meaningful,
    dns_data
):

    signals = []

    if age_meaningful and domain_age_days is not None:

        if domain_age_days < 7:

            signals.append({

                "name": "domain_registered_under_7_days",

                "evidence": {
                    "domain_age_days": domain_age_days
                },

                "weight": None

            })

        elif domain_age_days < 30:

            signals.append({

                "name": "domain_registered_under_30_days",

                "evidence": {
                    "domain_age_days": domain_age_days
                },

                "weight": None

            })

    # Inspect resolved IP addresses.

    for item in dns_data.get("ip_analysis", []):

        if not item["is_global"]:

            signals.append({

                "name": "non_global_ip_address",

                "evidence": item,

                "weight": None

            })

    return signals


# ==================================================
# MAIN DOMAIN ANALYZER
# ==================================================

def analyze_domain(parsed_url, offline=False):

    hostname = parsed_url["hostname"]

    domain_info = extract_domain_information(
        hostname
    )

    registered_domain = domain_info["registered_domain"]

    # IP address: RDAP and domain registration age
    # are not applicable.

    if domain_info["is_ip"]:

        ip = ipaddress.ip_address(hostname)
        ip_evidence = {
            "address": hostname,
            "is_private": ip.is_private,
            "is_loopback": ip.is_loopback,
            "is_reserved": ip.is_reserved,
            "is_global": ip.is_global,
        }
        ip_signals = []
        if not ip.is_global:
            ip_signals.append({
                "name": "non_global_ip_address",
                "evidence": ip_evidence,
                "weight": None,
            })

        return {
            "hostname": hostname,
            "registered_domain": None,
            "is_ip": True,
            "is_private_suffix": False,
            "dns": {
                "records": {},
                "statuses": {},
                "resolver_used": [],
                "ip_analysis": [ip_evidence],
            },
            "rdap": {
                "status": "not_applicable",
                "information": None,
            },
            "domain_age_days": None,
            "domain_age_tier": "unavailable",
            "age_meaningful": False,
            "signals": ip_signals,
        }

    if not registered_domain:

        return {

            "hostname": hostname,

            "registered_domain": None,

            "dns": {},

            "rdap": {
                "status": "not_applicable",
                "information": None
            },

            "domain_age_days": None,

            "domain_age_tier": "unavailable",

            "age_meaningful": False,

            "signals": []

        }

    # DNS analysis.

    dns_data = analyze_dns(
        hostname,
        registered_domain,
        offline=offline
    )

    # Shared hosting domains should not undergo
    # individual RDAP registration-age analysis.

    if domain_info["is_private_suffix"]:

        rdap_data = {

            "status": "not_applicable_shared_hosting",

            "information": None

        }

    else:

        rdap_data = analyze_rdap(
            registered_domain,
            offline=offline
        )

    information = rdap_data["information"]

    registration_date = None

    if information:

        registration_date = information.get(
            "registration_date"
        )

    age_meaningful = (
        not domain_info["is_private_suffix"]
    )

    if age_meaningful:

        age_days = calculate_domain_age(
            registration_date
        )

    else:

        age_days = None

    age_tier = classify_domain_age(
        age_days
    )

    signals = generate_domain_signals(
        age_days,
        age_meaningful,
        dns_data
    )

    return {

        "hostname": hostname,

        "registered_domain": registered_domain,

        "is_private_suffix": domain_info["is_private_suffix"],

        "dns": dns_data,

        "rdap": rdap_data,

        "domain_age_days": age_days,

        "domain_age_tier": age_tier,

        "age_meaningful": age_meaningful,

        "signals": signals

    }