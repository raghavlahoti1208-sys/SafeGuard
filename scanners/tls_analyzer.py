import json
import urllib.parse
import urllib.request
import urllib.error
import ipaddress
import socket
import ssl

from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    ec,
    dsa,
    ed25519,
    ed448,
)


CONNECT_TIMEOUT = 5
HANDSHAKE_TIMEOUT = 5
ALLOWED_PORTS = {443}

_CT_CACHE = {}


# ---------------------------------------------------------
# SIGNAL HELPER
# ---------------------------------------------------------

def make_signal(name, evidence):
    return {
        "name": name,
        "evidence": evidence,
        "weight": None
    }


# ---------------------------------------------------------
# IP VALIDATION
# ---------------------------------------------------------

def is_safe_public_ip(address):
    """Accept only globally routable IP addresses."""

    try:
        ip = ipaddress.ip_address(address)

        return (
            ip.is_global
            and not ip.is_private
            and not ip.is_loopback
            and not ip.is_reserved
            and not ip.is_link_local
            and not ip.is_multicast
            and not ip.is_unspecified
        )

    except ValueError:
        return False


def get_day3_ips(domain_result, hostname):
    """
    Extract IP addresses already obtained by Day 3.

    No DNS lookup is performed here.
    """

    addresses = []

    try:
        dns_data = domain_result.get("dns", {})
        records = dns_data.get("records", {})

        for record_type in ("A", "AAAA"):
            record_data = records.get(record_type, {})

            if record_data.get("status") in ("success", "ok"):
                addresses.extend(
                    record_data.get("records", [])
                )

    except (AttributeError, TypeError):
        pass

    # Direct IP URLs may not have A/AAAA records.
    try:
        ipaddress.ip_address(hostname)
        addresses.append(hostname)

    except ValueError:
        pass

    # Remove duplicates while preserving order.
    addresses = list(dict.fromkeys(addresses))

    # Reject unsafe addresses.
    return [
        address
        for address in addresses
        if is_safe_public_ip(address)
    ]


# ---------------------------------------------------------
# PUBLIC KEY INFORMATION
# ---------------------------------------------------------

def get_public_key_information(public_key):

    if isinstance(public_key, rsa.RSAPublicKey):
        return {
            "type": "RSA",
            "size": public_key.key_size
        }

    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return {
            "type": "EC",
            "size": public_key.key_size
        }

    if isinstance(public_key, dsa.DSAPublicKey):
        return {
            "type": "DSA",
            "size": public_key.key_size
        }

    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return {
            "type": "Ed25519",
            "size": None
        }

    if isinstance(public_key, ed448.Ed448PublicKey):
        return {
            "type": "Ed448",
            "size": None
        }

    return {
        "type": "Unknown",
        "size": None
    }


# ---------------------------------------------------------
# CERTIFICATE FIELD EXTRACTION
# ---------------------------------------------------------

def extract_certificate_fields(der_certificate):
    """
    Parse DER-encoded certificate using cryptography.
    """

    cert = x509.load_der_x509_certificate(
        der_certificate
    )

    # Subject Alternative Names.
    san_list = []

    try:
        san_extension = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )

        san_list = (
            san_extension.value.get_values_for_type(
                x509.DNSName
            )
            +
            [
                str(ip)
                for ip in san_extension.value.get_values_for_type(
                    x509.IPAddress
                )
            ]
        )

    except x509.ExtensionNotFound:
        pass

    # UTC-aware validity dates.
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    current_time = datetime.now(timezone.utc)

    days_remaining = (
        not_after - current_time
    ).days

    if current_time < not_before:
        validity_status = "not_yet_valid"

    elif current_time > not_after:
        validity_status = "expired"

    else:
        validity_status = "currently_valid"

    # Public key details.
    public_key = cert.public_key()

    key_information = get_public_key_information(
        public_key
    )

    # Issuer and subject comparison.
    # Equality indicates self-issued, not necessarily
    # cryptographically self-signed.
    self_issued = cert.issuer == cert.subject

    # Signature algorithm.
    signature_algorithm = (
        cert.signature_algorithm_oid._name
    )

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),

        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),

        "days_remaining": days_remaining,
        "validity_status": validity_status,

        "san": san_list,

        "serial_number": str(cert.serial_number),

        "signature_algorithm": signature_algorithm,
        "signature_algorithm_oid": (
            cert.signature_algorithm_oid.dotted_string
        ),

        "public_key": key_information,

        "self_issued": self_issued,
        "self_signed": self_issued,
        "self_signed_check": "issuer_subject_equality_heuristic"
    }


# ---------------------------------------------------------
# HOSTNAME MATCHING
# ---------------------------------------------------------

def normalize_hostname(hostname):
    """
    Convert a DNS hostname to lowercase IDNA ASCII.
    """

    try:
        return hostname.rstrip(".").encode("idna").decode("ascii").lower()

    except (UnicodeError, AttributeError):
        return None


def match_hostname_to_certificate(hostname, certificate):
    """
    Independently compare hostname against certificate SAN entries.

    Rules:
    - SAN is preferred.
    - Wildcard is allowed only as the complete leftmost label.
    - Wildcard matches exactly one hostname label.
    - No Common Name fallback is performed.
    """

    if not hostname or not certificate:
        return None

    san_entries = certificate.get("san", [])

    if not san_entries:
        return None

    # IP address matching.
    try:
        requested_ip = ipaddress.ip_address(hostname)

        for san in san_entries:
            try:
                if ipaddress.ip_address(san) == requested_ip:
                    return True

            except ValueError:
                continue

        return False

    except ValueError:
        pass

    normalized_host = normalize_hostname(hostname)

    if not normalized_host:
        return None

    host_labels = normalized_host.split(".")

    for san in san_entries:

        # Only DNS SAN entries are relevant here.
        if not isinstance(san, str):
            continue

        normalized_san = normalize_hostname(san)

        if not normalized_san:
            continue

        # Exact hostname match.
        if normalized_host == normalized_san:
            return True

        # Wildcard matching.
        if normalized_san.startswith("*."):

            suffix = normalized_san[2:]
            suffix_labels = suffix.split(".")

            # Wildcard must represent exactly one label.
            if len(host_labels) != len(suffix_labels) + 1:
                continue

            if host_labels[1:] == suffix_labels:
                return True

    return False


# ---------------------------------------------------------
# CERTIFICATE VERIFICATION ERROR CLASSIFICATION
# ---------------------------------------------------------

def classify_verification_error(error):
    """
    Classify common OpenSSL certificate verification errors.

    verify_code and verify_message are retained.
    """

    code = getattr(error, "verify_code", None)

    message = getattr(
        error,
        "verify_message",
        str(error)
    )

    message_lower = message.lower()

    # OpenSSL verification error codes.
    code_mapping = {
        9: "certificate_not_yet_valid",
        10: "certificate_expired",
        18: "self_signed_certificate",
        19: "incomplete_or_untrusted_chain",
        20: "incomplete_or_untrusted_chain",
        21: "incomplete_or_untrusted_chain",
        62: "hostname_mismatch"
    }

    if code in code_mapping:
        status = code_mapping[code]

    elif "hostname mismatch" in message_lower:
        status = "hostname_mismatch"

    elif "expired" in message_lower:
        status = "certificate_expired"

    elif "not yet valid" in message_lower:
        status = "certificate_not_yet_valid"

    elif "self-signed certificate" in message_lower:
        status = "self_signed_certificate"

    elif (
        "unable to get local issuer" in message_lower
        or "unable to get issuer" in message_lower
        or "unable to verify the first certificate" in message_lower
    ):
        status = "incomplete_or_untrusted_chain"

    else:
        status = "certificate_verification_failed"

    return {
        "status": status,
        "verify_code": code,
        "verify_message": message
    }


# ---------------------------------------------------------
# TLS CONNECTION
# ---------------------------------------------------------

def connect_and_read_certificate(
    ip_address,
    hostname,
    port,
    verify=True
):
    """
    Connect to an already-resolved IP.

    No DNS resolution and no HTTP request occur here.
    """

    is_ip_hostname = _is_ip(hostname)

    if verify:
        context = ssl.create_default_context()

        # IP URL: skip hostname matching,
        # but retain CA certificate validation.
        if is_ip_hostname:
            context.check_hostname = False

    else:
        context = ssl.SSLContext(
            ssl.PROTOCOL_TLS_CLIENT
        )

        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    # SNI must use original hostname, not pinned IP.
    server_hostname = (
        None if is_ip_hostname else hostname
    )

    with socket.create_connection(
        (ip_address, port),
        timeout=CONNECT_TIMEOUT
    ) as raw_socket:

        raw_socket.settimeout(HANDSHAKE_TIMEOUT)

        with context.wrap_socket(
            raw_socket,
            server_hostname=server_hostname
        ) as tls_socket:

            # No HTTP request is sent.
            # Read certificate and close immediately.
            der_certificate = tls_socket.getpeercert(
                binary_form=True
            )

            return {
                "der_certificate": der_certificate,
                "tls_version": tls_socket.version(),
                "cipher": tls_socket.cipher()
            }


# ---------------------------------------------------------
# MAIN TLS ANALYSIS
# ---------------------------------------------------------

def analyze_tls(parsed_url, domain_result):

    hostname = parsed_url.get("hostname")

    result = {
        "hostname": hostname,
        "status": "not_checked",
        "tls_available": None,
        "tls_version": None,
        "certificate": None,
        "verification": None,
        "signals": []
    }

    if not hostname:
        result["status"] = "invalid_hostname"
        return result

    # Only port 443 is permitted.
    requested_port = parsed_url.get("port")

    if requested_port is not None:

        try:
            requested_port = int(requested_port)

        except (ValueError, TypeError):
            result["status"] = "invalid_port"
            return result

        if requested_port not in ALLOWED_PORTS:
            result["status"] = "port_not_allowed"
            return result

    port = 443

    # Extract only IPs from Day 3.
    approved_ips = get_day3_ips(
        domain_result,
        hostname
    )

    if not approved_ips:
        result["status"] = "no_approved_public_ip"
        return result

    result["approved_ips"] = approved_ips

    failures = []

    for ip_address in approved_ips:

        # -------------------------------------------------
        # PASS 1: NORMAL CERTIFICATE VERIFICATION
        # -------------------------------------------------

        try:
            connection = connect_and_read_certificate(
                ip_address,
                hostname,
                port,
                verify=True
            )

            certificate = extract_certificate_fields(
                connection["der_certificate"]
            )

            result["status"] = "verified"
            result["tls_available"] = True

            result["tls_version"] = connection["tls_version"]
            result["certificate"] = certificate

            result["verification"] = {
                "certificate_valid": True,
                "hostname_check_performed": not _is_ip(hostname),
                "hostname_match": (
                    True if not _is_ip(hostname) else None
                ),
                "issuer_trusted": True
            }

            result["signals"].append(
                make_signal(
                    "tls_connection_successful",
                    f"Verified TLS connection to {hostname}"
                )
            )

            # Older TLS versions are hygiene issues,
            # not phishing signals.
            if connection["tls_version"] not in (
                "TLSv1.2",
                "TLSv1.3"
            ):
                result["tls_hygiene_note"] = (
                    "Older TLS version negotiated"
                )

            return result

        except ssl.SSLCertVerificationError as error:

            verification = classify_verification_error(
                error
            )

            # -------------------------------------------------
            # PASS 2: DIAGNOSTIC CERTIFICATE RETRIEVAL
            # -------------------------------------------------

            diagnostic_certificate = None
            diagnostic_tls_version = None

            try:
                diagnostic_connection = connect_and_read_certificate(
                    ip_address,
                    hostname,
                    port,
                    verify=False
                )

                diagnostic_certificate = extract_certificate_fields(
                    diagnostic_connection["der_certificate"]
                )

                diagnostic_tls_version = (
                    diagnostic_connection["tls_version"]
                )

            except Exception:
                # Diagnostic retrieval failure does not change
                # the original verification failure.
                pass

            result["status"] = verification["status"]
            result["tls_available"] = True

            result["tls_version"] = diagnostic_tls_version

            result["certificate"] = diagnostic_certificate

            hostname_match = None

            if diagnostic_certificate:
                hostname_match = match_hostname_to_certificate(
                    hostname,
                    diagnostic_certificate
                )

            result["verification"] = {
                "certificate_valid": False,
                "hostname_check_performed": not _is_ip(hostname),
                "hostname_match": (
                    None if _is_ip(hostname) else hostname_match
                ),
                "issuer_trusted": False,
                "verify_code": verification["verify_code"],
                "verify_message": verification["verify_message"]
            }

            result["signals"].append(
                make_signal(
                    verification["status"],
                    verification["verify_message"]
                )
            )

            # No additional self-signed signal is added here.
            # The verification error already provides that evidence.
            # Certificate metadata retains the self-issued heuristic.

            return result

        except socket.timeout:
            failures.append("timeout")

        except ConnectionRefusedError:
            failures.append("port_closed")

        except ConnectionResetError:
            failures.append("connection_reset")

        except ssl.SSLError as error:

            message = str(error).lower()

            if (
                "wrong version number" in message
                or "unknown protocol" in message
                or "unexpected eof" in message
            ):
                failures.append("no_tls")

            else:
                failures.append("tls_handshake_failed")

        except OSError:
            failures.append("network_error")

    # -----------------------------------------------------
    # NO SUCCESSFUL TLS CONNECTION
    # -----------------------------------------------------

    if failures and all(
        item == "timeout" for item in failures
    ):
        result["status"] = "timeout"

    elif failures and all(
        item == "port_closed" for item in failures
    ):
        result["status"] = "no_https_offered"

        result["signals"].append(
            make_signal(
                "no_https_offered",
                "Port 443 refused the connection"
            )
        )

    elif failures and all(
        item == "connection_reset" for item in failures
    ):
        result["status"] = "connection_reset"

    elif failures and all(
        item == "no_tls" for item in failures
    ):
        result["status"] = "no_tls"

    else:
        result["status"] = "connection_failed"

    result["tls_available"] = False
    result["failure_details"] = failures

    return result


# ---------------------------------------------------------
# IP HELPER
# ---------------------------------------------------------

def _is_ip(hostname):

    try:
        ipaddress.ip_address(hostname)
        return True

    except ValueError:
        return False


# ---------------------------------------------------------
# CERTIFICATE TRANSPARENCY LOOKUP
# ---------------------------------------------------------

def lookup_certificate_transparency(hostname, timeout=5):
    """
    Query crt.sh for certificate history.

    This does not contact the target website.
    Results are cached in memory.

    Transient failures are not cached.
    """

    if not hostname:
        return {
            "status": "invalid_hostname",
            "first_certificate_date": None,
            "certificate_count": None
        }

    try:
        ipaddress.ip_address(hostname)

        return {
            "status": "skipped_ip_address",
            "first_certificate_date": None,
            "certificate_count": None
        }

    except ValueError:
        pass

    if hostname in _CT_CACHE:
        return _CT_CACHE[hostname]

    query = urllib.parse.urlencode({
        "q": hostname,
        "output": "json"
    })

    url = f"https://crt.sh/?{query}"

    try:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "SafeGuard-URL-Analyzer/1.0"
            }
        )

        with urllib.request.urlopen(
            request,
            timeout=timeout
        ) as response:

            data = json.loads(
                response.read().decode("utf-8")
            )

        if not isinstance(data, list):
            raise ValueError(
                "Unexpected CT response format"
            )

        dates = []

        for entry in data:

            date_string = entry.get("not_before")

            if not date_string:
                continue

            try:
                date = datetime.fromisoformat(
                    date_string.replace("Z", "+00:00")
                )

                if date.tzinfo is None:
                    date = date.replace(
                        tzinfo=timezone.utc
                    )

                dates.append(date)

            except (ValueError, TypeError):
                continue

        if dates:

            earliest_date = min(dates)

            result = {
                "status": "success",
                "first_certificate_date": (
                    earliest_date.isoformat()
                ),
                "certificate_count": len(data)
            }

        else:

            result = {
                "status": "no_certificates_found",
                "first_certificate_date": None,
                "certificate_count": 0
            }

        # Cache successful responses only.
        _CT_CACHE[hostname] = result

        return result

    except urllib.error.HTTPError as error:

        if error.code in (502, 503, 504):
            status = "service_unavailable"
        else:
            status = "http_error"

        return {
            "status": status,
            "first_certificate_date": None,
            "certificate_count": None,
            "http_status_code": error.code,
            "error": str(error)
        }

    except (socket.timeout, TimeoutError):

        return {
            "status": "timeout",
            "first_certificate_date": None,
            "certificate_count": None
        }

    except urllib.error.URLError as error:

        reason = getattr(error, "reason", None)

        if isinstance(reason, (socket.timeout, TimeoutError)):
            status = "timeout"
        else:
            status = "lookup_failed"

        return {
            "status": status,
            "first_certificate_date": None,
            "certificate_count": None,
            "error": str(error)
        }

    except Exception as error:

        return {
            "status": "lookup_failed",
            "first_certificate_date": None,
            "certificate_count": None,
            "error": str(error)
        }