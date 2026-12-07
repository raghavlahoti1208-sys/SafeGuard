import argparse
import json
import sys

from scanners.lexical_analyzer import scan_url
from scanners.domain_analyzer import analyze_domain
from scanners.brand_detector import analyze_brand
from scanners.tls_analyzer import (
    analyze_tls,
    lookup_certificate_transparency
)

from core.risk_engine import score_url


def print_section(title):

    print("\n" + "=" * 64)
    print(f" {title}")
    print("=" * 64)


def print_json(data):

    print(
        json.dumps(
            data,
            indent=4,
            ensure_ascii=False,
            default=str
        )
    )


def run_analysis(url, offline=False):

    results = {
        "input_url": url,
        "parsed": None,
        "lexical": None,
        "domain": None,
        "brand": None,
        "tls": None,
        "ct": None,
        "module_errors": {}
    }

    # DAY 1 + DAY 2: URL PARSING AND LEXICAL ANALYSIS

    try:

        parsed_result = scan_url(url)

        results["parsed"] = parsed_result["parsed_url"]

        results["lexical"] = parsed_result["lexical_analysis"]

    except Exception as error:

        raise ValueError(
            f"URL parsing or lexical analysis failed: {error}"
        ) from error

    parsed = results["parsed"]

    # DAY 3: DNS AND RDAP

    try:

        results["domain"] = analyze_domain(
            parsed,
            offline=offline
        )

    except Exception as error:

        results["module_errors"]["domain_error"] = str(error)

    # DAY 4: BRAND ANALYSIS

    try:

        results["brand"] = analyze_brand(parsed)

    except Exception as error:

        results["module_errors"]["brand_error"] = str(error)

    # DAY 5: TLS AND CERTIFICATE TRANSPARENCY

    if parsed.get("scheme") == "https":

        if offline:

            results["tls"] = {
                "status": "skipped",
                "reason": "Offline mode",
                "signals": []
            }

            results["ct"] = {
                "status": "skipped",
                "reason": "Offline mode"
            }

        elif results["domain"] is None:

            results["tls"] = {
                "status": "skipped",
                "reason": (
                    "Domain analysis failed; "
                    "approved Day 3 IP addresses unavailable."
                ),
                "signals": []
            }

            results["ct"] = {
                "status": "skipped",
                "reason": "Domain analysis failed"
            }

        else:

            try:

                results["tls"] = analyze_tls(
                    parsed,
                    results["domain"]
                )

            except Exception as error:

                results["tls"] = {
                    "status": "skipped",
                    "reason": str(error),
                    "signals": []
                }

                results["module_errors"]["tls_error"] = str(error)

            try:

                results["ct"] = lookup_certificate_transparency(
                    parsed.get("hostname")
                )

            except Exception as error:

                results["ct"] = {
                    "status": "lookup_failed",
                    "error": str(error)
                }

    else:

        results["tls"] = {
            "status": "not_applicable_http",
            "reason": "The URL uses HTTP.",
            "signals": []
        }

        results["ct"] = {
            "status": "not_applicable_http"
        }

    # DAY 6: RISK SCORING

    results["assessment"] = score_url(
        parsed,
        {
            "lexical": results["lexical"],
            "domain": results["domain"],
            "brand": results["brand"],
            "tls": results["tls"],
            **results["module_errors"]
        }
    )

    return results


def print_terminal_report(results):

    print_section("URL PARSING AND NORMALIZATION")
    print_json(results["parsed"])

    print_section("LEXICAL ANALYSIS")
    print_json(results["lexical"])

    print_section("DNS / RDAP DOMAIN ANALYSIS")

    print_json(
        results["domain"]
        if results["domain"] is not None
        else {
            "status": "failed",
            "error": results["module_errors"].get(
                "domain_error"
            )
        }
    )

    print_section("BRAND / TYPOSQUATTING ANALYSIS")

    print_json(
        results["brand"]
        if results["brand"] is not None
        else {
            "status": "failed",
            "error": results["module_errors"].get(
                "brand_error"
            )
        }
    )

    print_section("TLS / SSL CERTIFICATE ANALYSIS")
    print_json(results["tls"])

    print_section("CERTIFICATE TRANSPARENCY ANALYSIS")
    print_json(results["ct"])

    report = results["assessment"]

    print_section("SAFEGUARD FINAL REPORT")

    print(f"URL:              {results['parsed']['normalized_url']}")

    print(f"Defanged URL:     {report['defanged_url']}")

    print(f"Risk score:       {report['risk_score']} / 100")

    print(f"Classification:   {report['classification']}")

    print(
        "Analysis coverage: "
        f"{report['analysis_coverage']['coverage_percent']}%"
    )

    print("\nCATEGORY BREAKDOWN")

    for category, details in report["category_scores"].items():

        cap_note = (
            f" (capped at {details['cap']})"
            if details["capped"]
            else f" (cap {details['cap']})"
        )

        print(
            f"  {category:<12}"
            f"{details['score']:>6.1f}"
            f"{cap_note}"
        )

    print("\nDETECTED INDICATORS")

    if not report["detected_signals"]:

        print("  No configured risk indicators detected.")

    for signal in report["detected_signals"]:

        print(
            f"  [+] {signal['name']} "
            f"(+{signal['weight']:g})"
        )

        print(
            "      Evidence: "
            + json.dumps(
                signal["evidence"],
                ensure_ascii=False
            )
        )

    if report["official_domain_match"]:

        print("\n[INFO] Known official registered domain matched.")

        print(
            "       This does not prove that the specific page "
            "is genuine or uncompromised."
        )

    missing = report["analysis_coverage"]["missing_modules"]

    if missing:

        print("\nCHECKS THAT COULD NOT COMPLETE")

        for module, reason in missing.items():

            print(f"  [-] {module}: {reason}")

    print("\nRECOMMENDED NEXT ACTION")

    print("  " + report["recommended_action"])

    print("\nDISCLAIMER")

    print("  " + report["disclaimer"])

    print("\n" + "=" * 64)
    print("                 ANALYSIS COMPLETED")
    print("=" * 64)


def main():

    parser = argparse.ArgumentParser(
        description="SafeGuard - URL Analysis Tool"
    )

    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run without live network lookups where supported."
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON output."
    )

    args = parser.parse_args()

    if not args.json:

        print("\n" + "=" * 64)
        print("                    SAFEGUARD")
        print("                 URL ANALYSIS TOOL")
        print("=" * 64)

    if args.json:
        print("Enter URL to analyse: ", end="", file=sys.stderr, flush=True)
    url = input().strip() if args.json else input("\nEnter URL to analyse: ").strip()

    if not url:

        if args.json:

            print_json({
                "status": "error",
                "error": "No URL entered."
            })

        else:

            print("\n[!] No URL entered.")

        return 2

    try:

        results = run_analysis(
            url,
            offline=args.offline
        )

    except Exception as error:

        if args.json:

            print_json({
                "status": "error",
                "classification": "Inconclusive",
                "risk_score": None,
                "error": str(error),
                "recommended_action": (
                    "The URL could not be analysed. Do not treat this "
                    "result as evidence that the URL is safe."
                )
            })

        else:

            print(f"\n[!] Analysis failed: {error}")

        return 1

    if args.json:

        print_json(results)

    else:

        print_terminal_report(results)

    return 0


if __name__ == "__main__":

    sys.exit(main())