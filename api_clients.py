import json
import os
import requests
from dotenv import load_dotenv

load_dotenv()


def query_abuseipdb(ip_address, test_mode):
    if test_mode:
        with open("test_data/abuseipdb_sample.json", "r") as f:
            raw_response = json.load(f)
    else:
        api_key = os.getenv("ABUSEIPDB_API_KEY")

        headers = {
            "Key": api_key,
            "Accept": "application/json"
        }

        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": 90
        }

        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check", headers=headers, params=params)

        raw_response = response.json()

    data = raw_response["data"]

    result = {
        "abuse_confidence_score": data["abuseConfidenceScore"],
        "total_reports": data["totalReports"],
        "country_code": data["countryCode"],
        "isp": data["isp"],
        "is_tor": data["isTor"]
    }

    return result


def query_virustotal(ip_address, test_mode):
    if test_mode:
        with open("test_data/virustotal_sample.json", "r") as f:
            raw_response = json.load(f)

    else:
        api_key = os.getenv("VIRUSTOTAL_API_KEY")

        headers = {
            "x-apikey": api_key
        }

        response = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}", headers=headers
        )
        raw_response = response.json()

    attributes = raw_response["data"]["attributes"]
    stats = attributes["last_analysis_stats"]

    result = {
        "malicious": stats["malicious"],
        "suspicious": stats["suspicious"],
        "harmless": stats["harmless"],
        "undetected": stats["undetected"],
        "reputation": attributes["reputation"],
        "country": attributes["country"],
        "as_owner": attributes["as_owner"]
    }

    return result
