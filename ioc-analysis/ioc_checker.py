
#!/usr/bin/env python3
import argparse
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LOG_FILE = Path(__file__).resolve().parent / "investigation_log.jsonl"


def log_investigation(indicator_type, indicator, status, stats=None):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "indicator_type": indicator_type,
        "indicator": indicator,
        "status": status,
        "virustotal_stats": stats,
    }
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as log:
            log.write(json.dumps(record) + "\n")
    except OSError as error:
        print(f"[SecureX SOC] Could not write investigation log: {error}")


def check_ip(value):
    try:
        address = ipaddress.ip_address(value)
        return f"Valid IP address: {address}"
    except ValueError:
        return "Invalid IP address"


def check_domain(value):
    domain = value.strip().rstrip(".").lower()
    if len(domain) > 253:
        return "Invalid domain: too long"

    labels = domain.split(".")
    pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

    if len(labels) >= 2 and all(pattern.fullmatch(label) for label in labels):
        return f"Valid domain: {domain}"

    return "Invalid domain"


def check_hash(value):
    value = value.lower()

    if re.fullmatch(r"[a-f0-9]{32}", value):
        return "Valid MD5 hash (legacy; not recommended for security)"
    if re.fullmatch(r"[a-f0-9]{40}", value):
        return "Valid SHA-1 hash (legacy; not recommended for security)"
    if re.fullmatch(r"[a-f0-9]{64}", value):
        return "Valid SHA-256 hash"

    return "Invalid or unsupported hash format"


def virustotal_lookup(indicator_type, value):
    api_key = os.environ.get("VT_API_KEY")

    if not api_key:
        print("[VirusTotal] API key is missing.")
        log_investigation(indicator_type, value, "api_key_missing")
        return

    endpoints = {
        "ip": "ip_addresses",
        "domain": "domains",
        "hash": "files",
    }

    if indicator_type == "ip":
        value = str(ipaddress.ip_address(value))
    elif indicator_type == "domain":
        value = value.strip().rstrip(".").lower()
    else:
        value = value.lower()

    url = (
        "https://www.virustotal.com/api/v3/"
        f"{endpoints[indicator_type]}/{urllib.parse.quote(value, safe='')}"
    )

    request = urllib.request.Request(
        url,
        headers={"x-apikey": api_key, "Accept": "application/json"},
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))

        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        if not stats:
            print("[VirusTotal] No analysis statistics returned.")
            log_investigation(indicator_type, value, "no_analysis_stats")
            return

        print("\n[VirusTotal] Latest available analysis")
        print(f"Malicious: {stats.get('malicious', 0)}")
        print(f"Suspicious: {stats.get('suspicious', 0)}")
        print(f"Harmless: {stats.get('harmless', 0)}")
        print(f"Undetected: {stats.get('undetected', 0)}")
        print("Note: Detection counts are signals, not proof of maliciousness.")

        log_investigation(indicator_type, value, "report_found", stats)
        print(f"[SecureX SOC] Investigation logged to: {LOG_FILE}")

    except urllib.error.HTTPError as error:
        if error.code == 401:
            print("[VirusTotal] Authentication failed. Check your API key.")
            status = "http_error_401"
        elif error.code == 403:
            print("[VirusTotal] Access denied or endpoint not permitted.")
            status = "http_error_403"
        elif error.code == 404:
            print("[VirusTotal] Indicator not found in VirusTotal.")
            status = "not_found"
        elif error.code == 429:
            print("[VirusTotal] API rate limit reached. Try again later.")
            status = "http_error_429"
        else:
            print(f"[VirusTotal] HTTP error: {error.code}")
            status = f"http_error_{error.code}"

        log_investigation(indicator_type, value, status)

    except (urllib.error.URLError, TimeoutError):
        print("[VirusTotal] Network error or request timed out.")
        log_investigation(indicator_type, value, "network_error")

    except (json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError):
        print("[VirusTotal] Could not parse the response.")
        log_investigation(indicator_type, value, "parse_error")


def main():
    parser = argparse.ArgumentParser(
        description="SecureX SOC - IOC format checker and VirusTotal lookup"
    )
    parser.add_argument(
        "type", choices=["ip", "domain", "hash"], help="Indicator type"
    )
    parser.add_argument("value", help="IP address, domain, or file hash")
    args = parser.parse_args()

    validators = {
        "ip": check_ip,
        "domain": check_domain,
        "hash": check_hash,
    }

    result = validators[args.type](args.value)
    print(f"[SecureX SOC] {result}")

    if result.startswith("Invalid"):
        log_investigation(args.type, args.value, "invalid_format")
        return

    virustotal_lookup(args.type, args.value)


if __name__ == "__main__":
    main()
