import sys
import ipaddress


def validate_ip(ip_string):
    try:
        ip_obj = ipaddress.ip_address(ip_string)
    except ValueError:
        print(f"Error: '{ip_string}' is not a valid IP address.")
        sys.exit(1)

    if ip_obj.is_private:
        print(
            f"Error: {ip_string} is a private IP address. This tool analyzes public IPs only.")
        sys.exit(1)

    return ip_obj


def main():
    if len(sys.argv) < 2:
        print("USAGE: python ip_analyzer.py <IP_ADDRESS> [--test]")
        sys.exit(1)

    ip_address = sys.argv[1]
    test_mode = "--test" in sys.argv

    validate_ip(ip_address)

    print(f"IP: {ip_address}")
    print(f"Test mode: {test_mode}")


if __name__ == "__main__":
    main()
