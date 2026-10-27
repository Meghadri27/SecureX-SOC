# SecureX SOC — AI-Powered Cybersecurity Monitoring System

> **Capstone status:** Demonstrates selected SIEM monitoring, endpoint-event detection, network traffic analysis, IOC reputation lookup, and MITRE ATT&CK alert-review workflows. The evidence collected so far does **not** establish a confirmed cyberattack.

## 1. Project summary

SecureX SOC is a practical cybersecurity lab built to explore how a small security operations team can collect endpoint events, inspect network traffic, enrich indicators with threat-intelligence reports, and organize findings for investigation.

The project combines:
- **Wazuh SIEM** for endpoint event collection, alerting, and dashboard-based review.
- **Windows Event Logs** and a custom Wazuh rule to validate a controlled event-to-alert path.
- **tcpdump and TShark** for packet capture and protocol-level analysis.
- **Python and VirusTotal API v3** for indicator format validation, reputation lookup, and investigation logging.
- **Python and MITRE ATT&CK** for illustrative category mappings and review of existing Wazuh alert mappings.

The word “AI-powered” is part of the capstone title, but the implemented components documented here are rule-based and API-assisted. They should not be described as a machine-learning detection engine unless a separate ML component is implemented and evaluated.

## 2. Architecture and data flow

```text
Windows endpoint
   │ Windows Event Logs
   ▼
Wazuh agent ───────────────► Wazuh manager on Ubuntu
                                  │
                                  ▼
                         Wazuh alerts / dashboard
                                  │
                         custom rule 100101
                                  ▼
                         dashboard evidence

Ubuntu VM network interface ─► tcpdump / TShark ─► PCAP analysis report

Analyst-supplied IP/domain/hash ─► Python IOC checker ─► VirusTotal API
                                                  └──► JSONL investigation log

Wazuh alert JSON ─► Python MITRE mapper ─► preserve existing mappings /
                                            flag unmapped alerts for review
```

The packet-analysis, IOC, and MITRE components are supporting investigation tools; they are not automatically integrated into a single live response pipeline in the current implementation.

## 3. Repository layout

```text
SecureX-SOC/
├── README.md
├── docs/
│   └── IMPLEMENTATION_WALKTHROUGH.md
├── reports/
│   ├── securex_incident_investigation_report.txt
│   ├── securex_network_evidence.txt
│   ├── securex_phase2_report.txt
│   └── securex_failed_logon_test.txt
├── network-evidence/
│   ├── securex_capture.pcap
│   └── securex_dns_https.pcap
├── ioc-analysis/
│   ├── ioc_checker.py
│   └── investigation_log.jsonl
├── mitre-analysis/
│   ├── mitre_mapper.py
│   ├── sample_alert.json
│   └── phase4_report.txt
└── wazuh-evidence/
    ├── SecureX_Custom_Rule_100101.png
    └── failed_logon_4625_alert.json
```

## 4. Environment and prerequisites

Documented lab environment:
- Ubuntu Server VM running Wazuh Manager 4.14.9.
- Windows endpoint with a Wazuh agent named `SecureX-Windows-Host`.
- Python 3.
- `tcpdump` and `tshark` for network analysis.
- Network access and a VirusTotal API key for IOC lookups.

The IOC checker reads its key from the environment variable `VT_API_KEY`. Do not hard-code the key in the script, commit it to version control, or include it in screenshots.

## 5. Reproducing the Python demonstrations

Run commands from the project root.

### IOC checker

Show supported arguments:

```bash
python3 ioc-analysis/ioc_checker.py --help
```

The interface is:

```text
ioc_checker.py {ip,domain,hash} value
```

Examples:
```bash
python3 ioc-analysis/ioc_checker.py ip 8.8.8.8
python3 ioc-analysis/ioc_checker.py domain google.com
python3 ioc-analysis/ioc_checker.py hash 2893762c58b9321755884758c0a4a0a1121dd14221405843b99c41ad69935ee0
python3 ioc-analysis/ioc_checker.py ip 999.999.999.999
```

A valid-format indicator is queried against the VirusTotal API if `VT_API_KEY` is set and the API allows the request. An invalid-format indicator is logged as `invalid_format` and is not submitted to VirusTotal.

The live script writes to `~/securex-ioc/investigation_log.jsonl` (relative to the account's home directory), not automatically to `SecureX-SOC/ioc-analysis/`. The copy in the repository is a snapshot unless the script's log path is changed.

### MITRE mapper

Show available commands:
```bash
python3 mitre-analysis/mitre_mapper.py --help
python3 mitre-analysis/mitre_mapper.py demo --help
python3 mitre-analysis/mitre_mapper.py wazuh --help
```

Illustrative mapping examples:
```bash
python3 mitre-analysis/mitre_mapper.py demo failed_login
python3 mitre-analysis/mitre_mapper.py demo powershell_execution
python3 mitre-analysis/mitre_mapper.py demo network_connection
python3 mitre-analysis/mitre_mapper.py demo file_integrity_change
```

Review one Wazuh alert JSON object:
```bash
python3 mitre-analysis/mitre_mapper.py wazuh mitre-analysis/sample_alert.json
```

The `wazuh` mode reads one alert from a file, or from standard input if no filename is provided. It preserves existing MITRE IDs, techniques, and tactics supplied in the alert. If no technique ID exists, it returns `unmapped_requires_review`; it does not invent a technique.

## 6. Evidence and results

### Wazuh custom rule
- Rule ID: `100101`
- Level: `5`
- Agent: `SecureX-Windows-Host`
- Description: `SecureX SOC: Custom Windows application event detected.`
- Dashboard query: `rule.id: 100101`
- Observed dashboard count at capture time: **4 hits**

This is evidence that the controlled test events reached Wazuh and matched the custom rule. It is not evidence of four attacks.

### Additional test: Windows failed logon
- Windows event ID: `4625` (failed logon).
- Wazuh rule ID: `60122`, alert level `5`.
- Evidence: `wazuh-evidence/failed_logon_4625_alert.json`.
- Report: `reports/securex_failed_logon_test.txt`.
- The event was found in both Wazuh archives and the alert log.
- The source address was `127.0.0.1`; the target account name was unavailable.
- Wazuh supplied MITRE mapping `T1531`; its suitability for this event requires review.

This test verifies event collection and rule evaluation. The cause remains undetermined; it does not establish brute-force activity or a confirmed cyberattack.

### Network capture A: baseline
- File: `securex_capture.pcap`
- Packets: 131
- Duration: 39.695736 seconds
- SHA-256: `258ea405323b11e4310998c14716088601be3ac9092c3296e7b934db4dcfd340`
- Observed SSH management traffic and Wazuh traffic on TCP port 1514.
- The port 1514 payload contained the recognizable header `001#!AES:`.

### Network capture B: DNS and TLS
- File: `securex_dns_https.pcap`
- Packets: 364
- Duration: 57.971953 seconds
- SHA-256: `2893762c58b9321755884758c0a4a0a1121dd14221405843b99c41ad69935ee0`
- DNS queries included `google.com` and `youtube.com`; TLS SNI for these domains was observed.
- Observed traffic was consistent with routine web browsing and monitoring.
- No confirmed malicious activity was established from the captures.

### IOC checker observations
Recorded tests included:
- `8.8.8.8`: report found; malicious 0, suspicious 0, harmless 53, undetected 39.
- `google.com`: report found; malicious 1, suspicious 0, harmless 61, undetected 30.
- The DNS/TLS capture hash returned `not_found`.
- `999.999.999.999` was rejected as invalid input.

A single VirusTotal detection is a signal requiring context, not proof that a domain is malicious. `not_found` means no report was available for that hash, not that it is safe. Results can change over time.

### MITRE alert review
A prior review covered 1,093 Wazuh alert records:
- 441 with existing MITRE IDs.
- 652 without MITRE IDs.
- Rule 60608 accounted for 539 unmapped records and described Windows Error Reporting LiveKernelEvent summaries.

Missing MITRE mappings are not automatically suspicious. Alerts need contextual review.

## 7. Important limitations

- The PCAPs are short samples and do not represent all traffic.
- Encrypted SSH/TLS content was not decrypted.
- The evidence does not confirm a cyberattack.
- MITRE demo mappings are hypotheses for triage, not detections.
- VirusTotal results are reputation data, not definitive verdicts.
- The current components are supporting tools; they are not presented as a fully automated, production SOC.
- The current implementation documented here does not demonstrate a machine-learning model.

## 8. Suggested presentation sequence

1. Introduce the security-monitoring problem and architecture.
2. Show the Wazuh dashboard filtered by `rule.id: 100101`.
3. Explain the controlled Windows test event and why a custom rule was used.
4. Show the PCAP analysis report and explain the normal DNS/TLS/SSH observations.
5. Run an IOC checker example and explain the JSONL record and reputation caveats.
6. Run a MITRE demo mapping and then inspect a sample Wazuh alert.
7. Close with limitations and future work, distinguishing completed features from proposed improvements.

## 9. Responsible use

Only inspect systems and indicators you are authorized to investigate. Protect API keys and potentially sensitive logs. Do not label a person, domain, file, or event malicious solely because of one detection or a missing MITRE mapping.
