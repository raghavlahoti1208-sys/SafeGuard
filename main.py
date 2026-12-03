from scanners.lexical_analyzer import scan_url


def main():

    print("\n" + "=" * 55)
    print("                    SAFEGUARD")
    print("                URL ANALYSIS TOOL")
    print("=" * 55)

    url = input("\nEnter URL to analyse: ")

    try:

        result = scan_url(url)

        parsed = result["parsed_url"]

        analysis = result["lexical_analysis"]

        print("\n[+] URL successfully parsed")

        print("\n" + "-" * 55)
        print("              PARSED URL INFORMATION")
        print("-" * 55)

        for key, value in parsed.items():

            print(f"{key.replace('_', ' ').title():25}: {value}")

        print("\n" + "-" * 55)
        print("                 LEXICAL ANALYSIS")
        print("-" * 55)

        print("\nExtracted Features:")

        for key, value in analysis["features"].items():

            print(f"{key.replace('_', ' ').title():25}: {value}")

        print("\nDetected Signals:")

        if analysis["signals"]:

            for signal in analysis["signals"]:

                print(f"\nSignal: {signal['name']}")

                print(f"Evidence: {signal['evidence']}")

                print(f"Weight: {signal['weight']}")

        else:

            print("No lexical signals detected.")

        print("\n" + "-" * 55)

        print(
            "Note: Lexical signals are indicators, "
            "not proof of malicious activity."
        )

        print("-" * 55)

    except (ValueError, TypeError) as error:

        print(f"\n[!] Invalid URL: {error}")


if __name__ == "__main__":
    main()