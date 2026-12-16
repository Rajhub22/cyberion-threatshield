# CYBERION THREATSHIELD
## Detection Engineering & Threat Hunting Platform

**Project Domain:** Cybersecurity  
**Project Type:** Detection Engineering and Threat Hunting  
**Technology Stack:** Python, Sigma, Splunk SPL, Pandas, Pytest  
**Platform:** Windows  

---

## 1. Project Overview

Cyberion ThreatShield is a defensive cybersecurity project designed to demonstrate security detection engineering, threat hunting, incident investigation, and incident response documentation.

The project analyses Windows security telemetry, develops Sigma-based detection rules, converts rules into Splunk Search Processing Language (SPL), investigates suspicious endpoint activities, and documents incident response procedures.

It combines Python-based log analysis with Sigma detection engineering and structured investigation documentation to demonstrate a repeatable SOC-oriented workflow.

## 2. Problem Statement

Security operations teams must identify suspicious activity from large volumes of security events.

Activities such as brute-force login attempts, credential dumping, suspicious process execution, privilege-related events, and security log clearing may indicate potential security incidents.

Without suitable detection logic and investigation procedures, suspicious activity can be overlooked or incorrectly classified.

Cyberion ThreatShield addresses this problem by developing detection rules, analysing security telemetry, documenting investigation findings, and preparing response playbooks.

## 3. Project Objectives

The main objectives are:

1. Analyse Windows security event data.
2. Detect suspicious authentication activity.
3. Develop reusable Sigma detection rules.
4. Map detection rules to MITRE ATT&CK technique identifiers.
5. Convert Sigma rules into Splunk SPL searches.
6. Conduct hypothesis-driven threat hunts.
7. Document incident investigations and findings.
8. Develop incident response playbooks.
9. Research and document Indicators of Compromise (IOCs).
10. Validate detection-rule syntax and test Python detection functionality.

## 4. Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.12 | Detection scripts and log analysis |
| Pandas | CSV data processing |
| Sigma | Standardised detection rules |
| pySigma / Sigma CLI | Rule validation and conversion |
| Splunk SPL | SIEM search query generation |
| Pytest | Automated testing |
| Windows Security Logs | Security event analysis |
| Sysmon telemetry | Endpoint investigation evidence |
| MITRE ATT&CK | Adversary technique references |

## 5. Project Architecture

The project follows this general workflow:

1. Security telemetry and sample datasets are collected.
2. Python scripts analyse selected event data.
3. Sigma rules describe suspicious activity.
4. Sigma rules are validated and converted into Splunk SPL.
5. Threat hunts investigate selected suspicious behaviours.
6. Findings are documented in incident reports.
7. Response playbooks describe recommended defensive actions.
8. IOC research records indicators and their investigation context.

The project is a local demonstration and detection-engineering implementation, not a production SOC or continuously operating SIEM.

## 6. Dataset Description

The project uses sample Windows security event data and publicly released OTRF investigation telemetry.

### 6.1 Windows Security Event Dataset

File: `datasets/windows_security_events.csv`

The sample dataset contains nine records with fields including:

- TimeCreated
- EventID
- IpAddress
- TargetUserName
- Computer

The dataset includes failed logon events (Event ID 4625) and a successful logon event (Event ID 4624).

It is used to demonstrate time-based brute-force detection.

### 6.2 OTRF Investigation Telemetry

The project also includes:

`datasets/otrf/psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json`

This publicly released telemetry supports investigation of suspicious LSASS memory access and related activity.

The dataset is used as investigation evidence and should not be interpreted as live activity from the user's computer or organisation.

## 7. Detection Methodology

### 7.1 Brute-Force Detection

The Python detection script is:

`scripts/detect_bruteforce.py`

The detection logic:

- Reads Windows security event data.
- Identifies failed logon events with Event ID 4625.
- Groups failed attempts by source IP address.
- Evaluates activity within a five-minute window.
- Generates an alert when the number of failed attempts exceeds five.

### 7.2 Demonstration Results

The sample dataset produces the following results:

| Source IP | Failed attempts | Result |
|---|---:|---|
| 192.0.2.10 | 6 | Possible brute-force alert |
| 198.51.100.20 | 2 | No brute-force alert |

The detection identifies six failed attempts from `192.0.2.10` within the configured time window.

The IP addresses belong to documentation ranges and are used for demonstration purposes, not as real attacker infrastructure.

### 7.3 Additional Detection Scripts

The project also contains:

- `scripts/detect_lsass_access.py`
- `scripts/detect_security_log_clearing.py`

These scripts support investigation of suspicious LSASS access and Windows security log-clearing activity.

## 8. Sigma Detection Engineering

The project contains **23 Sigma YAML detection rules** in the `rules/` directory.

The rules cover areas including:

- Failed logon attempts.
- Brute-force authentication activity.
- Remote Desktop logons.
- Account creation and account changes.
- Account lockout.
- Group membership changes.
- Special privileges assigned to a logon.
- PowerShell encoded-command execution.
- Suspicious command-line utilities.
- LSASS process access.
- Windows Defender and firewall-related changes.
- Scheduled task creation.
- Security log clearing.
- Suspicious service creation.
- WMI execution.

### 8.1 Rule Validation

Sigma rules were checked using the Sigma CLI.

Validation command:

`sigma check .\rules\`

Latest recorded validation result:

**0 errors, 0 condition errors, and 0 issues.**

This confirms that the rules passed the available Sigma validation checks. It does not independently prove that every rule detects malicious behaviour accurately in a production environment.

### 8.2 MITRE ATT&CK Mapping

The rules contain 21 distinct MITRE ATT&CK technique identifiers in their tags.

These identifiers represent the current rule-tag inventory. Individual mappings should be reviewed against the actual detection logic and supporting telemetry before being treated as validated detection coverage.

## 9. Splunk Integration

Sigma rules were converted into Splunk SPL using the Sigma CLI and the Splunk Windows processing pipeline.

The project contains 24 SPL files, including an additional combined brute-force query.

Example conversion command:

`sigma convert -t splunk -p splunk_windows`

Generated SPL searches can be used as a starting point for implementing the detections in Splunk.

**Important limitation:** The SPL files were generated through conversion, but the project does not claim that they were executed or validated against a live Splunk deployment.

## 10. Threat Hunting

The project includes two documented threat hunts.

### 10.1 HUNT-001: Suspicious LSASS Memory Access

File:

`threat-hunts/HUNT-001-LSASS-Memory-Access.md`

This investigation examines suspicious access to the Local Security Authority Subsystem Service (LSASS).

The investigation considers:

- `rundll32.exe`
- `lsass.exe`
- `comsvcs.dll`
- `lsass-comsvcs.dmp`
- Sysmon Event ID 10
- Sysmon Event ID 11

The findings document evidence associated with possible LSASS memory-dumping activity.

### 10.2 HUNT-002: Windows Security Audit Log Clearing

File:

`threat-hunts/HUNT-002-Security-Log-Clearing.md`

This investigation examines Windows Security Event ID 1102, which records the clearing of the Windows Security audit log.

The investigation documents the associated host and account context and discusses the importance of investigating unexpected audit-log clearing.

## 11. Incident Investigations

Two investigation reports are included.

### CASE-001: Suspected LSASS Credential Dumping

File:

`incident-reports/CASE-001-LSASS-Credential-Dumping.md`

Documents the evidence, timeline, root-cause assessment, potential impact, detection approach, and recommended response for suspicious LSASS activity.

### CASE-002: Windows Security Audit Log Cleared

File:

`incident-reports/CASE-002-Security-Log-Clearing.md`

Documents the investigation of Windows Security audit-log clearing, including evidence, impact assessment, closure classification, and recommended actions.

The reports are documented investigation scenarios based on the available telemetry, not claims of confirmed compromise of a live organisation.

## 12. Incident Response Playbooks

The project contains three response playbooks under `playbooks/`.

| Playbook | Purpose |
|---|---|
| credential-compromise.md | Responding to suspected credential compromise |
| lateral-movement.md | Investigating and containing suspected lateral movement |
| c2-beaconing.md | Investigating suspected command-and-control beaconing |

The playbooks include trigger conditions, initial investigation, evidence collection, containment, recovery, communication, and closure guidance.

They provide recommended response procedures; they do not represent automated containment actions performed by the project.

## 13. IOC Research

File:

`ioc-research/IOC-Research-Notes.md`

The IOC research document explains the identification, contextual review, and validation of indicators.

### 13.1 Indicators Observed

| Indicator | Investigation context |
|---|---|
| rundll32.exe | Process access to LSASS |
| lsass.exe | Target process |
| comsvcs.dll | Referenced in process command line and call trace |
| lsass-comsvcs.dmp | Dump-file creation evidence |
| WORKSTATION5 | Host associated with Event ID 1102 |
| wardog | Account associated with the Event ID 1102 investigation |

These are investigation indicators, not independently verified malicious IOCs.

### 13.2 Public Research Resources

The documented research resources include:

- VirusTotal
- AbuseIPDB
- URLhaus
- MalwareBazaar
- MITRE ATT&CK

No external reputation verdict is claimed for the indicators in this project.

## 14. Incident Reporting

The `incident-reports/` directory contains generated CSV alert outputs and investigation reports.

These records demonstrate how detection results and investigation findings can be documented for review.

The available CSV outputs include:

- `bruteforce_alerts.csv`
- `lsass_access_alerts.csv`
- `security_log_clearing_alerts.csv`

## 15. Automated Testing

The Python brute-force detection functionality was tested using Pytest.

Command:

`python -m pytest -v`

Latest recorded result:

**3 tests passed.**

The tests cover:

1. Detection of brute-force activity.
2. Normal failed-logon activity that should not trigger an alert.
3. Behaviour at the configured exact threshold.

These tests cover the brute-force detection module; they do not constitute complete automated test coverage of every project script or Sigma rule.

## 16. Screenshots and Evidence

The `screenshots/` directory contains the following project evidence:

1. `01_bruteforce_detection.png` — Brute-force detection output.
2. `02_time_based_bruteforce_detection.png` — Time-based detection demonstration.
3. `03_sigma_validation_success.png` — Successful Sigma validation.
4. `04_pytest_all_passed.png` — Automated test results.

## 17. Project Limitations

The project is a demonstration and learning implementation. Its limitations include:

- Uses sample and publicly released investigation telemetry rather than a live enterprise log pipeline.
- Does not operate as a continuously running production SOC platform.
- Does not claim live Splunk execution or validation.
- Does not claim that external threat-intelligence services returned malicious reputation verdicts.
- Detection quality depends on the available event data and rule conditions.
- The three Pytest tests focus on brute-force detection rather than the complete project.
- ATT&CK technique tags require individual semantic review.
- Response playbooks provide documented guidance rather than automated response execution.

## 18. Future Enhancements

Possible future improvements include:

1. Integration with a live Splunk environment.
2. Automated ingestion of Windows Event Logs.
3. Expanded unit and integration testing.
4. Improved detection tuning and false-positive analysis.
5. Automated IOC enrichment using threat-intelligence APIs.
6. A dashboard for alerts and investigation status.
7. Expanded ATT&CK mapping review and detection coverage assessment.
8. Automated incident response integrations.

## 19. Learning Outcomes

This project demonstrates practical work in:

- Windows security event analysis.
- Python-based security detection.
- Sigma detection-rule development.
- Sigma rule validation and SPL conversion.
- MITRE ATT&CK technique referencing.
- Hypothesis-driven threat hunting.
- Endpoint investigation and incident documentation.
- IOC research methodology.
- Incident response planning.
- Automated testing using Pytest.

## 20. Conclusion

Cyberion ThreatShield demonstrates a structured approach to defensive cybersecurity through detection engineering, threat hunting, incident investigation, and incident response documentation.

By combining Python detection scripts, Sigma rules, Splunk SPL generation, publicly released investigation telemetry, IOC research, and response playbooks, the project provides a practical foundation for understanding and documenting SOC-oriented security operations.

The project also identifies its testing and deployment limitations so that its results are presented accurately and can be extended in future work.