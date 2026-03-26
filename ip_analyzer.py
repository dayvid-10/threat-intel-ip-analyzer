import sys
import ipaddress
from api_clients import query_abuseipdb, query_virustotal
from risk_scoring import abuseipdb_score, virustotal_score, overall_threat_level
from datetime import datetime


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


def print_report(ip_address, abuseipdb_result, virustotal_result, abuse_rating, vt_rating, level, recommendation):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("")
    print("=" * 48)
    print("       THREAT INTELLIGENCE REPORT")
    print("=" * 48)
    print(f"  IP Address:      {ip_address}")
    print(f"  Timestamp:       {timestamp}")

    print("")
    print("  --- AbuseIPDB Results ---")
    if abuseipdb_result:
        print(
            f"  Confidence Score: {abuseipdb_result['abuse_confidence_score']}")
        print(f"  Total Reports:    {abuseipdb_result['total_reports']}")
        print(f"  Country:          {abuseipdb_result['country_code']}")
        print(f"  ISP:              {abuseipdb_result['isp']}")
        print(
            f"  Tor Exit Node:    {'Yes' if abuseipdb_result['is_tor'] else 'No'}")
        print(f"  Threat Rating:    {abuse_rating}")
    else:
        print("  Data unavailable - API query failed.")

    print("")
    print("  --- VirusTotal Results ---")
    if virustotal_result:
        total_engines = (virustotal_result['malicious'] + virustotal_result['suspicious']
                         + virustotal_result['harmless'] + virustotal_result['undetected'])
        ratio = virustotal_result['malicious'] / total_engines * 100

        print(
            f"  Malicious:        {virustotal_result['malicious']} / {total_engines} engines")
        print(f"  Detection Ratio:  {ratio:.1f}%")
        print(f"  Reputation Score: {virustotal_result['reputation']}")
        print(f"  Country:          {virustotal_result['country']}")
        print(f"  Network Owner:    {virustotal_result['as_owner']}")
        print(f"  Threat Rating:    {vt_rating}")
    else:
        print("  Data unavailable - API query failed.")

    print("")
    print("  --- Overall Assessment ---")
    print(f"  Threat Level:     {level}")
    print(f"  Recommendation:   {recommendation}")
    print("=" * 48)
    print("")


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

    print_report(ip_address, abuseipdb_result, virustotal_result,
                 abuse_rating, vt_rating, level, recommendation)


if __name__ == "__main__":
    main()
