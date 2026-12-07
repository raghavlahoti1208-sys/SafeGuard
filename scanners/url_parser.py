import re
import ipaddress
from urllib.parse import urlsplit

import tldextract


# Use the bundled Public Suffix List.
# This avoids downloading the list during execution.
extract_domain = tldextract.TLDExtract(
    suffix_list_urls=None
)


def normalize_url(raw_url):
    """
    Normalize user input and add HTTPS if the scheme is missing.
    """

    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("URL cannot be empty.")

    url = raw_url.strip()

    if any(ord(char) < 32 or char.isspace() for char in url):
        raise ValueError("URL contains whitespace or control characters.")

    if url.startswith("//"):
        url = "https:" + url

    elif "://" not in url:

        # Reject explicitly supplied non-HTTP schemes.
        scheme_match = re.match(
            r"^([a-zA-Z][a-zA-Z0-9+.-]*):",
            url
        )

        # Allow domain:port inputs such as example.com:8080
        is_domain_port = re.match(
            r"^[^/:?#]+:\d+(?:[/?#]|$)",
            url
        )

        if scheme_match and not is_domain_port:
            raise ValueError("Only HTTP and HTTPS schemes are supported.")

        url = "https://" + url

    return url


def normalize_hostname(hostname):
    """
    Normalize hostname:
    - Convert to lowercase.
    - Remove trailing dot.
    - Convert Unicode domains to ASCII/Punycode.
    """

    hostname = hostname.lower().rstrip(".")

    if not hostname:
        raise ValueError("Hostname cannot be empty.")

    try:
        ip = ipaddress.ip_address(hostname)
        return str(ip), ip

    except ValueError:
        pass

    # Detect integer-form IPv4 addresses.
    if hostname.isdecimal():

        number = int(hostname)

        if 0 <= number <= 4294967295:
            ip = ipaddress.IPv4Address(number)
            return str(ip), ip

        raise ValueError("Invalid numeric IP address.")

    # Convert Unicode hostname to ASCII/Punycode.
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Invalid internationalized hostname.")

    if len(ascii_hostname) > 253:
        raise ValueError("Hostname is too long.")

    labels = ascii_hostname.split(".")

    for label in labels:

        if (
            not label
            or len(label) > 63
            or not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                label
            )
        ):
            raise ValueError("Invalid hostname format.")

    return ascii_hostname, None


def parse_url(raw_url):
    """
    Parse and validate a URL.

    Returns:
        Dictionary containing normalized URL components.
    """

    # Step 1: Normalize input.
    url = normalize_url(raw_url)

    # Step 2: Parse URL.
    parsed = urlsplit(url)

    # Step 3: Validate scheme.
    scheme = parsed.scheme.lower()

    if scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    # Step 4: Extract hostname.
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid URL: hostname not found.")

    # Step 5: Extract port safely.
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port number.")

    # Step 6: Normalize hostname.
    ascii_hostname, ip_address = normalize_hostname(hostname)

    # SafeGuard analyses public web URLs. A single-label hostname such as
    # "not-a-valid-url" has no public domain boundary and must not receive
    # a reassuring risk verdict.
    if ip_address is None and "." not in ascii_hostname:
        raise ValueError("Invalid public hostname: expected a domain name.")

    # Step 7: Extract domain information.
    if ip_address is not None:

        subdomain = None
        domain = None
        suffix = None
        registered_domain = None

    else:

        extracted = extract_domain(ascii_hostname)

        subdomain = extracted.subdomain or None
        domain = extracted.domain or None
        suffix = extracted.suffix or None

        registered_domain = (
            extracted.top_domain_under_public_suffix or None
        )

    # Step 8: Decode hostname for display.
    try:
        unicode_hostname = ascii_hostname.encode(
            "ascii"
        ).decode("idna")
    except UnicodeError:
        unicode_hostname = ascii_hostname

    # Step 9: Return structured information.
    return {

        "original_url": raw_url,
        "normalized_url": url,

        "scheme": scheme,

        "hostname": ascii_hostname,
        "unicode_hostname": unicode_hostname,

        "port": port,

        "is_ip_address": ip_address is not None,
        "ip_version": ip_address.version if ip_address else None,

        "subdomain": subdomain,
        "domain": domain,
        "suffix": suffix,
        "registered_domain": registered_domain,

        "path": parsed.path or "/",
        "query": parsed.query,
        "fragment": parsed.fragment,

        "has_userinfo": parsed.username is not None
    }