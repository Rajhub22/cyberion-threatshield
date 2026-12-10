# Cyberion ThreatShield

**A Python and Sigma-Based Security Detection Project**

Cyberion ThreatShield is a cybersecurity detection project designed to identify suspicious Windows authentication activity and detect potential brute-force attacks.

The project demonstrates fundamental Security Operations Center (SOC) workflows using Python, Pandas, Sigma detection rules, and Splunk Search Processing Language (SPL).

## Project Features

- Windows failed-logon detection using Event ID 4625.
- Time-based brute-force detection.
- Source IP-based event grouping.
- Configurable failed-login threshold.
- CSV-based security event analysis.
- Automated incident report generation.
- Sigma detection rules.
- Sigma-to-Splunk query conversion.
- Pytest-based automated testing.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.12 | Detection implementation |
| Pandas | Security event analysis |
| Sigma | Detection rule format |
| pySigma / Sigma CLI | Rule conversion |
| Splunk SPL | SIEM query generation |
| Pytest | Automated testing |

## Project Structure

```text
cyberion-threatshield/
│
├── datasets/
│   └── windows_security_events.csv
│
├── documentation/
│   └── PROJECT_REPORT.md
│
├── incident-reports/
│   └── bruteforce_alerts.csv
│
├── rules/
│   ├── windows_failed_logon.yml
│   ├── windows_bruteforce.yml
│   ├── windows_failed_logon.spl
│   ├── windows_bruteforce.spl
│   └── windows_bruteforce_full.spl
│
├── scripts/
│   └── detect_bruteforce.py
│
├── sigma-rules/
│   └── windows_brute_force.yml
│
├── tests/
│   └── test_bruteforce.py
│
├── screenshots/
│   ├── 01_bruteforce_detection.png
│   └── 02_time_based_bruteforce_detection.png
│
├── coverage/
├── ioc-research/
├── playbooks/
├── presentation/
├── threat-hunts/
│
├── .gitignore
└── README.md
```

## Detection Methodology

The Python detection engine performs the following operations:

1. Reads Windows security events from a CSV dataset.
2. Converts event IDs and timestamps into appropriate data types.
3. Filters failed logon events using Event ID 4625.
4. Groups failed logons by source IP address.
5. Checks for more than five failed attempts within a rolling five-minute window.
6. Generates a high-severity alert when suspicious activity is detected.
7. Saves incident details in a CSV report.

### Detection Configuration

| Parameter | Value |
|---|---|
| Event ID | 4625 |
| Failed attempts | More than 5 |
| Detection window | 5 minutes |
| Grouping | Source IP address |
| Alert severity | High |

## Example Detection Result

The simulated dataset contains six failed login attempts from `192.0.2.10` within a five-minute rolling window.

The system identifies the suspicious activity and generates an alert.

```text
CYBERION THREATSHIELD
Time-Based Brute Force Detection
---------------------------------------------
[ALERT] Possible brute-force activity!
Source IP: 192.0.2.10
Failed attempts: 6
Detection time: 2026-12-07 10:04:30

[INFO] 198.51.100.20: No brute-force pattern detected

[+] Alert report saved successfully!
```

The incident report is saved in:

`incident-reports/bruteforce_alerts.csv`

## Project Screenshots

### 1. Brute-force Detection

![Brute-force Detection](screenshots/01_bruteforce_detection.png)

### 2. Time-Based Brute-force Detection

![Time-Based Brute-force Detection](screenshots/02_time_based_bruteforce_detection.png)

## Sigma and Splunk Integration

The project includes two primary Sigma detection rules:

- `windows_failed_logon.yml` identifies individual failed Windows logon events.
- `windows_bruteforce.yml` correlates failed logons by source IP and time window.

The rules can be converted into Splunk SPL using Sigma CLI.

Example conversion:

```powershell
sigma convert -t splunk -p splunk_windows rules\windows_failed_logon.yml rules\windows_bruteforce.yml
```

The generated Splunk query uses a five-minute rolling time window and identifies more than five failed logon events per source IP.

**Note:** Query generation has been verified, but execution against a live Splunk instance has not been tested.

## Installation

Clone the repository:

```powershell
git clone https://github.com/Rajhub22/cyberion-threatshield.git
cd cyberion-threatshield
```

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install pandas pytest watchdog loguru pySigma
```

Install the Splunk Sigma backend:

```powershell
sigma plugin install splunk
```

## Run the Detection Script

```powershell
python scripts\detect_bruteforce.py
```

## Run Automated Tests

```powershell
python -m pytest -v
```

### Verified Test Results

| Test Case | Result |
|---|---|
| Brute-force detection | PASSED |
| Normal failed logins | PASSED |
| Exact threshold | PASSED |

**Total: 3 tests passed, 0 failed.**

## Detailed Documentation

For the complete technical explanation, architecture, implementation, detection methodology, test results, and project limitations, see:

[`documentation/PROJECT_REPORT.md`](documentation/PROJECT_REPORT.md)

## Project Limitations

- Detection currently uses a simulated CSV dataset.
- Live Windows event collection is not implemented.
- Splunk queries have not been executed against a live Splunk instance.
- Equivalent runtime behaviour between the Python and Splunk implementations has not been verified.
- The prototype records the first qualifying alert per source IP during each execution.

## Learning Outcomes

This project demonstrates practical experience with:

- Windows authentication event analysis.
- Security event filtering and correlation.
- Brute-force attack detection.
- Python-based security automation.
- Sigma detection engineering.
- Splunk query generation.
- Automated testing and incident reporting.
- Basic SOC detection workflows.

## Future Improvements

- Integrate live Windows Security Event collection.
- Validate detection queries in a live Splunk environment.
- Add additional Windows security detection rules.
- Expand automated testing.
- Improve incident response automation.
- Develop an interactive security monitoring dashboard.

## Disclaimer

This project is developed for educational and cybersecurity learning purposes. The included dataset contains simulated security events and does not represent real attacks.

## Project Status

**Development Status:** Working Prototype

### Verified Components

- Python-based brute-force detection.
- CSV-based security event analysis.
- Automated incident alert reporting.
- Sigma detection rule conversion to Splunk SPL.
- Three automated unit tests passed.