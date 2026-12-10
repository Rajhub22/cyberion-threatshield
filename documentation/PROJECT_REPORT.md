# Cyberion ThreatShield
## Technical Project Report

**Project Domain:** Cybersecurity  
**Project Type:** Security Detection and Analysis  
**Technology Stack:** Python, Pandas, Sigma, Splunk SPL, Pytest  
**Project Status:** Working Prototype

---

## 1. Project Overview

Cyberion ThreatShield is a Python and Sigma-based cybersecurity detection project designed to identify suspicious Windows authentication activity, particularly possible brute-force attacks.

The system analyses Windows Security Event data, identifies repeated failed login attempts, groups events by source IP address, and generates alerts when suspicious activity exceeds a configured threshold.

The project demonstrates fundamental Security Operations Center (SOC) workflows, including security event analysis, detection engineering, incident reporting, and SIEM query generation.

## 2. Problem Statement

Brute-force attacks involve repeated attempts to gain unauthorized access by guessing account credentials.

Monitoring failed authentication events can help security analysts identify suspicious login patterns.

Cyberion ThreatShield addresses this problem by analysing failed Windows logon events and detecting repeated failures within a defined time window.

## 3. Project Objectives

- Analyse Windows authentication event data.
- Identify failed login attempts using Event ID 4625.
- Detect possible brute-force activity.
- Group failed events by source IP address.
- Generate automated security alerts.
- Save incident details in CSV format.
- Develop Sigma detection rules.
- Convert Sigma rules into Splunk SPL queries.
- Validate detection logic using automated tests.

## 4. Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.12 | Detection implementation |
| Pandas | Security event processing |
| Sigma | Detection rule definition |
| pySigma / Sigma CLI | Sigma rule conversion |
| Splunk SPL | SIEM query generation |
| Pytest | Automated testing |

## 5. System Architecture

The system follows this workflow:

1. Load the Windows Security Event CSV dataset.
2. Convert event IDs and timestamps into appropriate data types.
3. Filter failed logon events (Event ID 4625).
4. Group events by source IP address.
5. Analyse events within a rolling five-minute window.
6. Generate an alert when more than five failures are detected.
7. Save incident details to a CSV report.

## 6. Dataset Description

The project uses a simulated Windows Security Event dataset.

File: `datasets/windows_security_events.csv`

The dataset contains nine events and five fields:

| Field | Description |
|---|---|
| TimeCreated | Event timestamp |
| EventID | Windows event identifier |
| IpAddress | Source IP address |
| TargetUserName | Target account |
| Computer | Computer name |

### Relevant Windows Event IDs

- Event ID 4625: Failed logon.
- Event ID 4624: Successful logon.

The dataset contains six failed attempts from `192.0.2.10` and two failed attempts from `198.51.100.20`, along with one successful logon event.

These are simulated events using documentation-only IP addresses.

## 7. Detection Methodology

The Python detection engine is implemented in:

`scripts/detect_bruteforce.py`

The detection configuration is:

| Parameter | Value |
|---|---|
| Event ID | 4625 |
| Failed attempt threshold | More than 5 |
| Detection window | 5 minutes |
| Grouping method | Source IP address |
| Alert severity | High |

The script uses Pandas to process the event dataset and Python datetime operations to evaluate failed logon timestamps.

For each source IP, it checks whether more than five failed login attempts occurred within a rolling five-minute window.

The first qualifying pattern for each IP generates an alert.

## 8. Detection Results

### Brute-force activity detected

Source IP: `192.0.2.10`

- Failed attempts: 6
- Detection time: 2026-12-07 10:04:30
- Severity: High
- Result: Possible brute-force activity detected.

### Normal activity

Source IP: `198.51.100.20`

- Failed attempts: 2
- Successful logons: 1
- Result: No brute-force pattern detected.

## 9. Incident Reporting

The system automatically generates an incident report.

Output file:

`incident-reports/bruteforce_alerts.csv`

The report includes:

- Detection name
- Source IP address
- Number of failed attempts
- Detection timestamp
- Severity

This provides a basic record of detected security incidents.

## 10. Sigma Detection Engineering

The project includes two primary Sigma rules.

### Windows Failed Logon Rule

File: `rules/windows_failed_logon.yml`

Identifies failed Windows authentication events using Event ID 4625.

### Windows Brute-force Correlation Rule

File: `rules/windows_bruteforce.yml`

Uses event-count correlation to identify more than five failed logon events from the same IP address within five minutes.

Both rules use MITRE ATT&CK credential access technique T1110.

## 11. Splunk Integration

The project includes generated Splunk Search Processing Language queries.

Main query file:

`rules/windows_bruteforce_full.spl`

The generated query:

- Filters Windows failed logon events.
- Groups activity by source IP.
- Uses a five-minute rolling time window.
- Identifies counts exceeding five.
- Displays relevant detection information.

The project demonstrates Sigma-to-Splunk query generation. Execution against a live Splunk environment has not been verified.

## 12. Automated Testing

The project uses Pytest for unit testing.

Test file: `tests/test_bruteforce.py`

Verified test results:

| Test case | Result |
|---|---|
| test_brute_force_detected | PASSED |
| test_normal_failed_logins | PASSED |
| test_exact_threshold | PASSED |

**Total: 3 tests passed, 0 failed.**

## 13. Screenshots and Evidence

The project includes two screenshots:

1. `screenshots/01_bruteforce_detection.png`
2. `screenshots/02_time_based_bruteforce_detection.png`

These screenshots provide visual evidence of the detection output.

## 14. Project Limitations

- The current implementation analyses a simulated CSV dataset.
- Live Windows event collection is not implemented.
- Splunk queries have not been executed against a live Splunk instance.
- Python uses a rolling five-minute window, while the generated Splunk query uses a rolling time-window approach; equivalent runtime behaviour has not been verified.
- The prototype records the first qualifying alert per source IP during each execution.

## 15. Learning Outcomes

This project demonstrates practical learning in:

- Windows security event analysis.
- Authentication failure monitoring.
- Brute-force detection.
- Python-based security automation.
- Pandas data processing.
- Sigma detection engineering.
- Splunk SPL query generation.
- Incident reporting.
- Automated testing.
- Basic SOC detection workflows.

## 16. Future Enhancements

- Integrate live Windows Security Event collection.
- Execute and validate detection queries in Splunk.
- Add more authentication and security detection rules.
- Improve incident response automation.
- Expand automated testing.
- Develop a dashboard for security alert monitoring.

## 17. Conclusion

Cyberion ThreatShield demonstrates a basic security detection workflow for identifying possible Windows authentication brute-force activity.

By combining Python-based event analysis, Sigma detection rules, Splunk query generation, automated incident reporting, and unit testing, the project provides a practical introduction to SOC operations and detection engineering.

**Disclaimer:** This project is intended for educational and cybersecurity learning purposes. It uses simulated security event data and does not represent a production security monitoring system.