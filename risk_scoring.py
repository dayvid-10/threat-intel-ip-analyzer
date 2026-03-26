
def abuseipdb_score(abuseipdb_result):
    score = abuseipdb_result["abuse_confidence_score"]
    total_reports = abuseipdb_result["total_reports"]

    if score > 80:
        rating = "HIGH"
    elif score >= 40:
        rating = "MEDIUM"
    else:
        rating = "LOW"

    if rating == "MEDIUM" and total_reports > 100:
        rating = "HIGH"

    return rating


def virustotal_score(virustotal_result):
    malicious = virustotal_result["malicious"]
    suspicious = virustotal_result["suspicious"]
    harmless = virustotal_result["harmless"]
    undetected = virustotal_result["undetected"]

    total_engines = malicious + suspicious + harmless + undetected
    detection_ratio = malicious / total_engines

    if detection_ratio > 0.20:
        rating = "HIGH"
    elif detection_ratio >= 0.05:
        rating = "MEDIUM"
    else:
        rating = "LOW"

    return rating


def overall_threat_level(abuseipdb_rating, virustotal_rating):
    if abuseipdb_rating == "HIGH" or virustotal_rating == "HIGH":
        level = "HIGH"
        recommendation = "Block IP and investigate related activity immediately."
    elif abuseipdb_rating == "MEDIUM" or virustotal_rating == "MEDIUM":
        level = "MEDIUM"
        recommendation = "Flag for review and monitor for further activity."
    else:
        level = "LOW"
        recommendation = "No immediate action required."

    return level, recommendation
