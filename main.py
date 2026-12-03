import argparse
import json

from scanners.lexical_analyzer import scan_url
from scanners.domain_analyzer import analyze_domain


def print_section(title):

    print("\n" + "=" * 60)
    print(f"{title:^60}")
    print("=" * 60)


def print_json(data):

    print(
        json.dumps(
            data,
            indent=4,
            default=str
        )
    )


def main():

    parser = argparse.ArgumentParser(
        description="SafeGuard URL Analysis Tool"
    )

    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run analysis without DNS or RDAP network requests"
    )

    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("                       SAFEGUARD")
    print("                  URL ANALYSIS TOOL")
    print("=" * 60)

    if args.offline:

        print("\n[!] Offline mode enabled.")

        print("DNS and RDAP network lookups will be skipped.")

    url = input("\nEnter URL to analyse: ").strip()

    try:

        # ==========================================
        # DAY 1 AND DAY 2: URL PARSING + LEXICAL SCAN
        # ==========================================

        result = scan_url(url)

        parsed = result["parsed_url"]

        lexical = result["lexical_analysis"]

        print("\n[+] URL successfully parsed")

        print_section("PARSED URL INFORMATION")

        for key, value in parsed.items():

            print(
                f"{key.replace('_', ' ').title():30}: {value}"
            )

        print_section("LEXICAL ANALYSIS")

        print("\nExtracted Features:")

        for key, value in lexical["features"].items():

            print(
                f"{key.replace('_', ' ').title():30}: {value}"
            )

        print("\nDetected Lexical Signals:")

        if lexical["signals"]:

            for signal in lexical["signals"]:

                print(f"\nSignal: {signal['name']}")

                print(f"Evidence: {signal['evidence']}")

                print(f"Weight: {signal['weight']}")

        else:

            print("No lexical signals detected.")

        print(
            "\nNote: Lexical signals are indicators, "
            "not proof of malicious activity."
        )

        # ==========================================
        # DAY 3: DNS AND RDAP DOMAIN ANALYSIS
        # ==========================================

        print_section("DOMAIN INTELLIGENCE ANALYSIS")

        print("\n[+] Starting DNS and RDAP analysis...")

        domain_result = analyze_domain(
            parsed,
            offline=args.offline
        )

        print("\nHostname:")

        print(domain_result.get("hostname"))

        print("\nRegistered Domain:")

        print(domain_result.get("registered_domain"))

        # ==========================================
        # DNS INFORMATION
        # ==========================================

        print_section("DNS ANALYSIS")

        dns_data = domain_result.get("dns", {})

        print("\nResolver Used:")

        print(dns_data.get("resolver_used", []))

        print("\nDNS Record Status:")

        statuses = dns_data.get("statuses", {})

        if statuses:

            for record, status in statuses.items():

                print(f"{record:15}: {status}")

        else:

            print("DNS information unavailable.")

        print("\nDNS Records:")

        records = dns_data.get("records", {})

        if records:

            for record_type, record_data in records.items():

                print(f"\n{record_type}:")

                print_json(record_data)

        else:

            print("No DNS records available.")

        # ==========================================
        # IP ADDRESS ANALYSIS
        # ==========================================

        print_section("RESOLVED IP ANALYSIS")

        ip_analysis = dns_data.get(
            "ip_analysis",
            []
        )

        if ip_analysis:

            for ip in ip_analysis:

                print_json(ip)

        else:

            print("No resolved IP addresses available.")

        # ==========================================
        # RDAP INFORMATION
        # ==========================================

        print_section("RDAP REGISTRATION ANALYSIS")

        rdap_data = domain_result.get(
            "rdap",
            {}
        )

        print("\nRDAP Status:")

        print(rdap_data.get("status"))

        print("\nRegistration Information:")

        information = rdap_data.get("information")

        if information:

            print_json(information)

        else:

            print("Registration information unavailable.")

        # ==========================================
        # DOMAIN AGE
        # ==========================================

        print_section("DOMAIN AGE ANALYSIS")

        print(
            f"Domain Age (Days): "
            f"{domain_result.get('domain_age_days')}"
        )

        print(
            f"Age Classification: "
            f"{domain_result.get('domain_age_tier')}"
        )

        print(
            f"Age Meaningful: "
            f"{domain_result.get('age_meaningful')}"
        )

        # ==========================================
        # DOMAIN SIGNALS
        # ==========================================

        print_section("DOMAIN SIGNALS")

        signals = domain_result.get("signals", [])

        if signals:

            for signal in signals:

                print(f"\nSignal: {signal['name']}")

                print(f"Evidence: {signal['evidence']}")

                print(f"Weight: {signal['weight']}")

        else:

            print("No domain signals detected.")

        # ==========================================
        # FINAL SUMMARY
        # ==========================================

        print_section("ANALYSIS SUMMARY")

        print("URL parsing: Successful")

        print("Lexical analysis: Completed")

        print("Domain analysis: Completed")

        print(
            f"DNS Status: "
            f"{'Offline' if args.offline else 'Executed'}"
        )

        print(
            f"RDAP Status: "
            f"{rdap_data.get('status')}"
        )

        print(
            f"Total Lexical Signals: "
            f"{len(lexical['signals'])}"
        )

        print(
            f"Total Domain Signals: "
            f"{len(signals)}"
        )

        print("\n" + "=" * 60)

        print(
            "SafeGuard provides indicators, "
            "not a definitive phishing verdict."
        )

        print("=" * 60)

    except (ValueError, TypeError, KeyError) as error:

        print(f"\n[!] Analysis error: {error}")

    except Exception as error:

        print(f"\n[!] Unexpected error: {error}")


if __name__ == "__main__":

    main()
