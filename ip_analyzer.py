import sys
import ipaddress
from api_clients import query_abuseipdb, query_virustotal
from risk_scoring import abuseipdb_score, virustotal_score, overall_threat_level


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

    abuseipdb_result = query_abuseipdb(ip_address, test_mode)
    virustotal_result = query_virustotal(ip_address, test_mode)

    if abuseipdb_result is None and virustotal_result is None:
        print("Error: Both API queries failed. Cannot produce a report.")
        sys.exit(1)

    abuse_rating = abuseipdb_score(
        abuseipdb_result) if abuseipdb_result else "UNAVAILABLE"
    vt_rating = virustotal_score(
        virustotal_result) if virustotal_result else "UNAVAILABLE"
    level, recommendation = overall_threat_level(abuse_rating, vt_rating)

    print(f"AbuseIPDB Rating: {abuse_rating}")
    print(f"VirusTotal Rating: {vt_rating}")
    print(f"Overall Threat Level: {level}")
    print(f"Recommendation: {recommendation}")


if __name__ == "__main__":
    main()
