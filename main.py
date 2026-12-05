import argparse
import json

from scanners.lexical_analyzer import scan_url
from scanners.domain_analyzer import analyze_domain
from scanners.brand_detector import analyze_brand
from scanners.tls_analyzer import (
    analyze_tls,
    lookup_certificate_transparency
)


def print_section(title):
    print("\n" + "=" * 60)
    print(f" {title}")
    print("=" * 60)


def print_json(data):
    print(
        json.dumps(
            data,
            indent=4,
            default=str,
            ensure_ascii=False
        )
    )


def main():

    parser = argparse.ArgumentParser(
        description="SafeGuard - URL Analysis Tool"
    )

    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run analysis without network requests"
    )

    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("                    SAFEGUARD")
    print("                 URL ANALYSIS TOOL")
    print("=" * 60)

    url = input("\nEnter URL to analyse: ").strip()

    if not url:
        print("\n[!] No URL entered.")
        return

    # --------------------------------------------------
    # STAGE 1 & 2: URL PARSING AND LEXICAL ANALYSIS
    # --------------------------------------------------

    try:
        result = scan_url(url)

        parsed = result["parsed_url"]
        lexical = result["lexical_analysis"]

    except (ValueError, TypeError, KeyError) as error:
        print(f"\n[!] URL analysis failed: {error}")
        return

    print_section("URL PARSING AND NORMALIZATION")
    print_json(parsed)

    print_section("LEXICAL ANALYSIS")
    print_json(lexical)

    # --------------------------------------------------
    # STAGE 3: DNS AND RDAP DOMAIN INTELLIGENCE
    # --------------------------------------------------

    print_section("DNS / RDAP DOMAIN ANALYSIS")

    domain_result = None

    try:
        domain_result = analyze_domain(
            parsed,
            offline=args.offline
        )

        print_json(domain_result)

    except (ValueError, TypeError, KeyError) as error:
        print(f"[!] Domain analysis could not be completed: {error}")

    # --------------------------------------------------
    # STAGE 4: BRAND AND TYPOSQUATTING ANALYSIS
    # --------------------------------------------------

    print_section("BRAND / TYPOSQUATTING ANALYSIS")

    try:
        brand_result = analyze_brand(parsed)
        print_json(brand_result)

    except (ValueError, TypeError, KeyError) as error:
        print(f"[!] Brand analysis could not be completed: {error}")

    # --------------------------------------------------
    # STAGE 5: TLS / SSL CERTIFICATE ANALYSIS
    # --------------------------------------------------

    print_section("TLS / SSL CERTIFICATE ANALYSIS")

    if args.offline:
        print("[INFO] TLS analysis skipped in offline mode.")

    elif domain_result is None:
        print("[!] TLS analysis skipped because Day 3 domain analysis failed.")

    else:
        try:
            tls_result = analyze_tls(
                parsed,
                domain_result
            )

            print_json(tls_result)

        except Exception as error:
            print(f"[!] TLS analysis could not be completed: {error}")

    # --------------------------------------------------
    # STAGE 5: CERTIFICATE TRANSPARENCY
    # --------------------------------------------------

    print_section("CERTIFICATE TRANSPARENCY ANALYSIS")

    if args.offline:
        print("[INFO] CT lookup skipped in offline mode.")

    else:
        try:
            ct_result = lookup_certificate_transparency(
                parsed.get("hostname")
            )

            print_json(ct_result)

        except Exception as error:
            print(f"[!] CT lookup could not be completed: {error}")

    # --------------------------------------------------
    # FINAL MESSAGE
    # --------------------------------------------------

    print("\n" + "=" * 60)
    print("              ANALYSIS COMPLETED")
    print("=" * 60)

    print("\nNote: SafeGuard currently generates analysis signals.")
    print("A lack of detected signals does not guarantee that a URL is safe.")

    if args.offline:
        print("\n[INFO] Offline mode was enabled.")


if __name__ == "__main__":
    main()
