# Threat Intelligence IP Analyzer

A Python CLI tool that automates the investigation of suspicious IP addresses by querying multiple threat intelligence APIs. It simulates the "alert enrichment" process used by SOC (Security Operations Center) analysts — taking a single IP address and producing a structured threat assessment in seconds.

## What It Does

Enter a suspicious IP address, and the tool:

1. Validates the input (rejects invalid or private IPs)
2. Queries **AbuseIPDB** for abuse reports, confidence scores, and ISP data
3. Queries **VirusTotal** for malicious detection rates across 90+ antivirus engines
4. Applies a category-based risk scoring model to each source independently
5. Calculates an overall threat level using worst-case-wins logic
6. Outputs a formatted investigation report

## Example Output

```
================================================
       THREAT INTELLIGENCE REPORT
================================================
  IP Address:      185.220.101.45
  Timestamp:       2026-03-26 21:45:00

  --- AbuseIPDB Results ---
  Confidence Score: 100
  Total Reports:    98
  Country:          DE
  ISP:              Network for Tor-Exit traffic.
  Tor Exit Node:    Yes
  Threat Rating:    HIGH

  --- VirusTotal Results ---
  Malicious:        17 / 94 engines
  Detection Ratio:  18.1%
  Reputation Score: -21
  Country:          DE
  Network Owner:    Stiftung Erneuerbare Freiheit
  Threat Rating:    MEDIUM

  --- Overall Assessment ---
  Threat Level:     HIGH
  Recommendation:   Block IP and investigate related activity immediately.
================================================
```

## Scoring Methodology

Each intelligence source is rated independently:

**AbuseIPDB Rating:**
- **HIGH** — Abuse confidence score above 80, or Medium score with 100+ reports
- **MEDIUM** — Abuse confidence score between 40 and 80
- **LOW** — Abuse confidence score below 40

**VirusTotal Rating:**
- **HIGH** — More than 20% of engines flagged the IP as malicious
- **MEDIUM** — Between 5% and 20% of engines flagged the IP
- **LOW** — Fewer than 5% of engines flagged the IP

**Overall Threat Level** uses worst-case-wins logic: if either source rates HIGH, the overall level is HIGH. This follows a conservative security principle — false negatives (missing a real threat) are more costly than false positives (over-flagging a safe IP).

## Setup

### Prerequisites

- Python 3.8+
- Free API keys from [AbuseIPDB](https://www.abuseipdb.com/) and [VirusTotal](https://www.virustotal.com/)

### Installation

```bash
git clone https://github.com/dayvid-10/threat-intel-ip-analyzer.git
cd threat-intel-ip-analyzer
python -m venv venv
source venv/bin/activate    # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### API Key Configuration

Create a `.env` file in the project root:

```
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
VIRUSTOTAL_API_KEY=your_virustotal_key_here
```

## Usage

### Live Mode (queries real APIs)

```bash
python ip_analyzer.py 185.220.101.45
```

### Test Mode (uses saved sample data, no API calls)

```bash
python ip_analyzer.py 185.220.101.45 --test
```

Test mode allows you to run the tool without API keys or internet access. It uses saved API responses from the `test_data/` directory, making it useful for development, testing, and demonstration.

## Project Structure

```
threat-intel-ip-analyzer/
├── ip_analyzer.py          # CLI entry point, input validation, report output
├── api_clients.py          # API integration for AbuseIPDB and VirusTotal
├── risk_scoring.py         # Scoring model and threat level calculation
├── test_data/
│   ├── abuseipdb_sample.json    # Saved API response for test mode
│   └── virustotal_sample.json   # Saved API response for test mode
├── requirements.txt
├── .env                    # API keys (not committed)
├── .gitignore
└── README.md
```

## Error Handling

The tool handles common failure scenarios gracefully:

- **Invalid input** — rejects malformed IPs and private/internal addresses with clear error messages
- **Missing API keys** — detects missing `.env` configuration before making requests
- **API timeouts** — 10-second timeout prevents the tool from hanging
- **HTTP errors** — handles authentication failures (401), rate limits (429), and server errors (500)
- **Partial results** — if one API fails, the tool still produces a report with available data rather than crashing

## Technologies

- Python 3
- requests (HTTP client)
- python-dotenv (environment variable management)
- ipaddress (IP validation, standard library)

## Future Enhancements

- Cloud provider IP detection (check if IP belongs to AWS, Azure, or GCP ranges)
- Additional intelligence sources (Shodan, GreyNoise, DNS resolution)
- Improved scoring model with weighted aggregation
- Web-based investigation dashboard (Flask/FastAPI)
- Security automation workflow integration (n8n/SOAR)
- Bulk IP analysis from file input
