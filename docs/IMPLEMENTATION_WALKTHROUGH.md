# SecureX SOC — Detailed Implementation Walkthrough

This guide explains the implemented lab for judges, reviewers, and other competitors. It distinguishes completed work from illustrative demonstrations and future improvements.

## 1. The problem being explored

A small security operations team may need to answer several questions:
- Are endpoint events reaching a central monitoring platform?
- Can a known event pattern trigger an alert?
- What protocols and endpoints are visible in a packet capture?
- Does an IP address, domain, or file hash have a threat-intelligence report?
- Can existing alerts be organized using MITRE ATT&CK without making unsupported claims?

SecureX SOC demonstrates selected workflows for those questions. It is a lab and capstone prototype, not a claim of complete enterprise protection.

## 2. Architecture and roles of each component

### Wazuh manager and Windows agent
The Windows endpoint produces Windows Event Log records. The Wazuh agent forwards configured events to the Wazuh manager on Ubuntu. The manager evaluates rules and exposes alerts in the dashboard.

The custom rule test demonstrates the event path:
1. Generate a controlled Windows Application event with the expected provider and event ID.
2. The Windows agent collects the event.
3. The Wazuh manager evaluates the event against rules.
4. Rule `100101` matches the event.
5. The analyst filters the dashboard with `rule.id: 100101`.
6. The screenshot preserves the visible result as project evidence.

The dashboard showed four matching events at the time of the screenshot. These are test matches, not four real attacks.

### Network analysis
`tcpdump` captures packets into PCAP files. `tshark` reads the captures and summarizes protocols and fields. The PCAPs are then interpreted in context and recorded in a report.

### IOC checker
The Python script checks whether a user-provided IP, domain, or hash has a supported format. If valid, it sends a GET request to VirusTotal API v3 and logs the response status and available analysis statistics.

### MITRE mapper
The Python tool has two modes:
- `demo`: returns one of four explicitly illustrative mappings.
- `wazuh`: summarizes one Wazuh alert JSON object, preserves its supplied MITRE fields, and flags alerts without a technique ID for manual review.

These are separate supporting utilities; the current evidence does not show a fully automated pipeline from Wazuh alert to IOC lookup to response action.

## 3. Wazuh custom detection: rule 100101

### What the rule is intended to do

The custom rule matches a Windows event with:
- Event ID `9001`
- Provider name `SecureX-SOC-Test`
- Wazuh group condition `windows`
- Rule ID `100101`
- Alert level `5`

The configured description is:

`SecureX SOC: Custom Windows application event detected.`

### Controlled test event

The recorded Windows PowerShell test command was:

```powershell
Write-EventLog -LogName Application -Source "SecureX-SOC-Test" -EventId 9001 -EntryType Information -Message "SecureX FINAL RULE VALIDATION 03"
```

This is a controlled test event, not an attack. It is useful because the expected provider and event ID are known in advance.

### Dashboard verification

In Wazuh Threat Hunting → Events, use the query:

```text
rule.id: 100101
```

At the time the screenshot was taken, the dashboard displayed four hits. Verify:
- rule ID is `100101`;
- the rule description matches the custom SecureX text;
- the agent is `SecureX-Windows-Host`;
- the alert level is 5;
- the event details correspond to the expected test event.

Save the screenshot as `wazuh-evidence/SecureX_Custom_Rule_100101.png`.

### What this proves and does not prove

It proves that the tested Windows events reached the manager and matched the rule. It does not prove detection of an adversary, a successful attack simulation, or comprehensive endpoint coverage.

## 4. Network traffic analysis

Tools used: `tcpdump` and TShark.

### Capture A — baseline traffic

File: `network-evidence/securex_capture.pcap`

- 131 packets
- 39.695736 seconds
- approximately 13 kB
- SHA-256:
  `258ea405323b11e4310998c14716088601be3ac9092c3296e7b934db4dcfd340`

Recorded observations:
- SSH between `10.0.2.15:22` and `10.0.2.2:54559`.
- Traffic between `10.0.2.2:49735` and `10.0.2.15:1514`.
- SSH was associated with `sshd`.
- Port 1514 was associated with `wazuh-remoted`.
- The port 1514 payload included the recognizable header `001#!AES:`.

Interpretation: this is consistent with SSH management and Wazuh communication. The recognizable header is an observation; it is not by itself a security verdict.

### Capture B — DNS and TLS traffic

File: `network-evidence/securex_dns_https.pcap`

- 364 packets
- 57.971953 seconds
- approximately 48 kB
- SHA-256:
  `2893762c58b9321755884758c0a4a0a1121dd14221405843b99c41ad69935ee0`

Recorded protocol summary:
- Ethernet: 364 frames
- IPv4: 364 frames
- TCP: 356 frames
- UDP: 8 frames
- SSH: 189 packets
- TLS: 23 packets
- DNS: 8 packets

DNS queries included `google.com` and `youtube.com`, with A and AAAA query types. Responses used DNS response code 0 (`No error`). The recorded DNS server was `192.168.29.1`.

TLS SNI observations:
- `google.com` with destination `192.178.158.113`
- `youtube.com` with destination `142.250.146.190`

The destinations matched addresses returned in the captured DNS responses.

Interpretation: these observations were consistent with normal web browsing and monitoring. No confirmed malicious activity was established from the two short captures.

### Limitations of PCAP findings

- The captures are time-limited snapshots of one interface.
- Encrypted payloads were not interpreted as plaintext.
- A short capture without suspicious indicators cannot prove a system is uncompromised.
- No confirmed attack simulation or malicious indicator was recorded for this phase.

### Reproducibility checks

From the project root, confirm the capture files exist:

```bash
ls -lh network-evidence/*.pcap
sha256sum network-evidence/*.pcap
```

Compare the computed hashes with the report before submitting. If a hash differs, investigate whether the file was changed or the wrong capture was copied.

## 5. IOC checker: implementation and examples

Source: `ioc-analysis/ioc_checker.py`

### Input interface

```text
ioc_checker.py [-h] {ip,domain,hash} value
```

Check usage:

```bash
python3 ioc-analysis/ioc_checker.py --help
```

### Step A — format validation

The program uses Python's `ipaddress` module for IP addresses.
- A valid IP is normalized by Python before the lookup.
- An invalid IP such as `999.999.999.999` is rejected.
- Invalid format is logged as `invalid_format` and is not submitted to VirusTotal.

Domain validation:
- trims surrounding whitespace;
- removes a trailing dot;
- lowercases the name;
- checks maximum length and label syntax.

Hash validation accepts:
- 32 hexadecimal characters for MD5 (marked legacy);
- 40 hexadecimal characters for SHA-1 (marked legacy);
- 64 hexadecimal characters for SHA-256.

These are format checks. They do not verify that a hash corresponds to a known or safe file.

### Step B — VirusTotal lookup

The script reads the API key from the `VT_API_KEY` environment variable. It uses VirusTotal API v3 endpoints:
- IP: `ip_addresses`
- domain: `domains`
- hash: `files`

The API key is sent in the `x-apikey` request header. The request uses a 15-second timeout. The script does not upload files; the hash mode queries a report for the supplied hash.

Example commands:

```bash
python3 ioc-analysis/ioc_checker.py ip 8.8.8.8
python3 ioc-analysis/ioc_checker.py domain google.com
python3 ioc-analysis/ioc_checker.py hash 2893762c58b9321755884758c0a4a0a1121dd14221405843b99c41ad69935ee0
python3 ioc-analysis/ioc_checker.py ip 999.999.999.999
```

A live lookup requires a valid key, network connectivity, an available report, and permission/rate-limit allowance from VirusTotal.

### Step C — log the investigation

Each log record contains:
- UTC timestamp;
- indicator type;
- indicator value;
- status;
- VirusTotal analysis statistics, when available.

The format is JSON Lines: one JSON object per line. This makes the log easy to append and process with scripts.

**Log path:** the checker writes to `investigation_log.jsonl` in the same directory as `ioc_checker.py`, using `Path(__file__).resolve().parent`. In the submitted project, the log is stored at `ioc-analysis/investigation_log.jsonl`, regardless of the current working directory.

### Recorded results and careful interpretation

- `8.8.8.8`: report found; malicious 0, suspicious 0, harmless 53, undetected 39.
- `google.com`: report found; malicious 1, suspicious 0, harmless 61, undetected 30.
- PCAP SHA-256 `2893762c58b9321755884758c0a4a0a1121dd14221405843b99c41ad69935ee0`: `not_found`.
- `999.999.999.999`: `invalid_format`.

A single malicious engine detection is not sufficient to conclude a domain is malicious. Investigators should consider context, reputation history, passive DNS, certificate details, and independent sources where appropriate. A `not_found` response only means a report was not available for that indicator at that time.

### API error handling

The code has separate statuses/messages for:
- missing API key;
- HTTP 401 authentication failure;
- HTTP 403 access denied or endpoint not permitted;
- HTTP 404 indicator not found;
- HTTP 429 rate limit;
- other HTTP errors;
- network errors or timeouts;
- response parsing errors;
- missing analysis statistics.

Never include the API key in source code, logs, screenshots, or a public repository.

## 6. MITRE ATT&CK mapper: implementation and examples

Source: `mitre-analysis/mitre_mapper.py`

### Mode 1 — illustrative mapping

The tool includes these fixed category mappings:

| Input category | Technique | Tactic | Meaning in this demo |
|---|---|---|---|
| `failed_login` | T1110 — Brute Force | Credential Access | Suspicious/repeated authentication failures warrant review |
| `powershell_execution` | T1059.001 — PowerShell | Execution | PowerShell execution warrants investigation |
| `network_connection` | T1071 — Application Layer Protocol | Command and Control | Inspect application-layer communication in context |
| `file_integrity_change` | T1565.001 — Stored Data Manipulation | Impact | A file change may warrant integrity investigation |

Run examples:

```bash
python3 mitre-analysis/mitre_mapper.py demo failed_login
python3 mitre-analysis/mitre_mapper.py demo powershell_execution
python3 mitre-analysis/mitre_mapper.py demo network_connection
python3 mitre-analysis/mitre_mapper.py demo file_integrity_change
```

The output includes `mapping_type: illustrative_rule_based` and a note that the mapping is a hypothesis, not confirmation of malicious activity.

This is a small rule-based demonstration. It is not a trained AI model and does not infer attacker intent from arbitrary raw telemetry.

### Mode 2 — review one Wazuh alert

Usage:

```bash
python3 mitre-analysis/mitre_mapper.py wazuh mitre-analysis/sample_alert.json
```

The tool reads one Wazuh alert JSON object and extracts:
- timestamp and alert ID;
- agent name;
- rule ID, description, level, and groups;
- decoder;
- existing MITRE technique IDs, technique names, and tactics;
- full log text.

If MITRE IDs already exist, the result is `existing_wazuh_mapping`. If none exist, the result is `unmapped_requires_review`.

The tool does not automatically assign a technique to an unmapped alert. This is deliberate: missing metadata is not enough evidence to make a defensible ATT&CK mapping.

The script accepts a file path or can read JSON from standard input. It checks that the input is an object containing a `rule` object, and reports file/JSON/validation errors through its argument parser.

### Recorded alert-review findings

A prior review of 1,093 Wazuh alert records found:
- 441 records with existing MITRE IDs;
- 652 records without MITRE IDs;
- rule 60608 accounted for 539 unmapped records and described Windows Error Reporting LiveKernelEvent summaries.

Other examples reviewed:
- Rule 60642: Software protection service scheduled successfully.
- Rule 5501: PAM login session opened, existing T1078 mapping.
- Rule 5402: successful sudo to ROOT executed, existing T1548.003 mapping.
- Rule 52002: AppArmor denial involving `tcpdump`.

These examples must be interpreted in context. A privileged action or an AppArmor denial may be expected behavior in a lab. The rule label alone does not establish an attack.

## 7. Evidence integrity and documentation

Before submission, run:

```bash
find . -maxdepth 2 -type f -printf '%P (%s bytes)\n' | sort
sha256sum network-evidence/*.pcap
python3 -m py_compile ioc-analysis/ioc_checker.py mitre-analysis/mitre_mapper.py
```

The file inventory shows what is included; hashes help identify changes to PCAPs; compilation checks Python syntax but does not prove that every runtime path works.

Keep these evidence types distinct:
- **Raw evidence:** PCAPs, logs, original alert JSON, screenshots.
- **Analysis artifacts:** phase reports and the consolidated investigation report.
- **Tools:** Python source code.
- **Demonstration output:** illustrative MITRE mappings and controlled test events.

## 8. Judge-facing explanation (suggested script)

“SecureX SOC is a small security monitoring and investigation lab. I first configured Wazuh on Ubuntu and connected a Windows endpoint. I created a custom rule that matches a controlled Windows Application event with provider `SecureX-SOC-Test` and event ID 9001. I then verified that the event appeared in Threat Hunting under rule 100101 and saved the dashboard evidence.

Next, I used tcpdump and TShark to examine two short packet captures. One showed SSH management and Wazuh traffic; the other showed DNS queries and TLS SNI for Google and YouTube. The captures did not establish malicious activity, and I document that limitation.

I then built a Python IOC checker that validates IP, domain, and hash formats, queries VirusTotal reports, handles common API errors, and appends results to a JSONL log. Finally, I built a MITRE mapper with clearly labeled example mappings and a Wazuh alert review mode that preserves existing mappings and flags unmapped records for manual review.

The result is a working demonstration of selected monitoring and triage workflows. I do not claim that the lab confirmed an attack or that the illustrative mappings are detections.”

## 9. Likely judge questions and suggested answers

**Q: Why use Wazuh?**
A: It provides a central manager, endpoint agents, rule-based alerting, and a dashboard suitable for a small lab.

**Q: What does rule 100101 prove?**
A: It proves that the controlled Windows test event reached Wazuh and matched the custom rule. It does not prove detection of a real attack.

**Q: Why did you analyze PCAP files?**
A: Packet captures provide evidence of visible protocols, endpoints, DNS lookups, and TLS metadata. They complement endpoint logs but have limited scope.

**Q: Is `google.com` malicious because VirusTotal showed one detection?**
A: No. One detection is a signal that needs context and corroboration, not a definitive verdict.

**Q: Why leave some MITRE alerts unmapped?**
A: To avoid inventing technique labels. An unmapped alert is flagged for investigation, and a mapping should be supported by event evidence.

**Q: Is the project truly AI-powered?**
A: The implemented modules documented here are rule-based and API-assisted. A trained ML detection component is not demonstrated in this version. The title is retained from the capstone brief; future work could evaluate an ML component using a labeled dataset and documented metrics.

**Q: What are the main limitations?**
A: Short PCAP captures, encrypted traffic, no confirmed attack simulation, dependence on VirusTotal availability and reports, and illustrative rather than automatically inferred MITRE mappings.

## 10. Future improvements (not yet completed)

These are recommendations, not current features:
- Integrate the IOC checker with a controlled alert-enrichment workflow.
- Add unit tests and structured error/exit codes.
- Add configurable project-relative logging.
- Add reproducible test fixtures for sample Wazuh alerts.
- Perform a documented, authorized attack simulation and verify expected alerts.
- Add a real ML experiment only if labeled data, train/test separation, evaluation metrics, and limitations can be documented.
- Add a dashboard view for triage metrics and alert-review status.
