
#!/usr/bin/env python3
import argparse
import json
import sys
from pathlib import Path

# Demonstration mappings only. These are hypotheses, not detections.
MITRE_MAPPINGS = {
    "failed_login": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Repeated or suspicious authentication failures.",
    },
    "powershell_execution": {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution",
        "description": "PowerShell execution that warrants investigation.",
    },
    "network_connection": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Potential application-layer protocol use; inspect context.",
    },
    "file_integrity_change": {
        "technique_id": "T1565.001",
        "technique_name": "Stored Data Manipulation",
        "tactic": "Impact",
        "description": "A file change that may require integrity investigation.",
    },
}


def analyze_wazuh_alert(alert):
    """Summarize an existing Wazuh alert without inventing MITRE mappings."""
    rule = alert.get("rule", {})
    mitre = rule.get("mitre", {})
    technique_ids = mitre.get("id", [])
    techniques = mitre.get("technique", [])
    tactics = mitre.get("tactic", [])

    if isinstance(technique_ids, str):
        technique_ids = [technique_ids]
    if isinstance(techniques, str):
        techniques = [techniques]
    if isinstance(tactics, str):
        tactics = [tactics]

    if technique_ids:
        mapping_status = "existing_wazuh_mapping"
    else:
        mapping_status = "unmapped_requires_review"

    return {
        "source": "Wazuh",
        "timestamp": alert.get("timestamp"),
        "alert_id": alert.get("id"),
        "agent": alert.get("agent", {}).get("name"),
        "rule_id": rule.get("id"),
        "rule_description": rule.get("description"),
        "severity_level": rule.get("level"),
        "groups": rule.get("groups", []),
        "decoder": alert.get("decoder", {}).get("name"),
        "existing_mitre": {
            "technique_ids": technique_ids,
            "techniques": techniques,
            "tactics": tactics,
        },
        "mapping_status": mapping_status,
        "full_log": alert.get("full_log"),
        "note": (
            "Existing Wazuh mappings are preserved as supplied. "
            "Unmapped alerts are not automatically assigned a technique; "
            "review event evidence before proposing a mapping."
        ),
    }


def load_json(path):
    with Path(path).open("r", encoding="utf-8") as file:
        return json.load(file)


def main():
    parser = argparse.ArgumentParser(
        description="SecureX SOC - MITRE ATT&CK mapper and Wazuh alert reviewer"
    )
    subparsers = parser.add_subparsers(dest="mode", required=True)

    demo = subparsers.add_parser(
        "demo", help="Run an illustrative event-category mapping"
    )
    demo.add_argument("event", choices=sorted(MITRE_MAPPINGS))

    wazuh = subparsers.add_parser(
        "wazuh", help="Analyze a single Wazuh alert JSON object"
    )
    wazuh.add_argument(
        "file",
        nargs="?",
        help="Path to a JSON file containing one alert; omit to read stdin",
    )

    args = parser.parse_args()

    if args.mode == "demo":
        result = {
            "event_category": args.event,
            **MITRE_MAPPINGS[args.event],
            "mapping_type": "illustrative_rule_based",
            "note": "A hypothesis for triage, not confirmation of malicious activity.",
        }
    else:
        try:
            if args.file:
                alert = load_json(args.file)
            else:
                alert = json.load(sys.stdin)

            if not isinstance(alert, dict) or not isinstance(alert.get("rule"), dict):
                raise ValueError("Expected a Wazuh alert JSON object with a rule field.")

            result = analyze_wazuh_alert(alert)
        except (OSError, json.JSONDecodeError, ValueError) as error:
            parser.error(str(error))

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
