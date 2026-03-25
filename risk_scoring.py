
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
