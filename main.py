from scanners.url_parser import parse_url


def main():

    print("\n" + "=" * 50)
    print("                 SAFEGUARD")
    print("             URL ANALYSIS TOOL")
    print("=" * 50)

    url = input("\nEnter URL to analyse: ")

    try:

        result = parse_url(url)

        print("\n[+] URL successfully parsed")

        print("\n" + "-" * 50)

        for key, value in result.items():

            print(f"{key.replace('_', ' ').title():25}: {value}")

        print("-" * 50)

    except ValueError as error:

        print(f"\n[!] Invalid URL: {error}")


if __name__ == "__main__":
    main()