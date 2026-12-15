
# IOC Research Notes — Cyberion ThreatShield

## 1. Purpose

This document describes the process used to identify, research, validate, and operationalize Indicators of Compromise (IOCs) during security investigations.

## 2. IOC Categories

| IOC type | Description | Example |
|---|---|---|
| IP address | Network address associated with suspicious communication | External IP |
| Domain | Suspicious domain name | Unknown domain |
| File hash | SHA256 or MD5 identifying a file | SHA256 hash |
| Process | Suspicious executable or process activity | rundll32.exe |
| File path | Suspicious file location | LSASS dump file |

## 3. Indicators Observed in Our Dataset

The OTRF investigation identified the following evidence:

| Indicator | Observation | Context |
|---|---|---|
| rundll32.exe | Process access to LSASS | Sysmon Event ID 10 |
| lsass.exe | Target process | Potential credential access |
| comsvcs.dll | Referenced in process command line and call trace | LSASS memory-dumping activity |
| lsass-comsvcs.dmp | Dump-file creation observed | Sysmon Event ID 11 |
| WORKSTATION5 | Host associated with Event ID 1102 | Security log clearing |
| wardog | Account associated with Event ID 1102 | Audit log investigation |

These are investigation indicators, not independently verified malicious IOCs.

## 4. Threat Intelligence Research Sources

The following public resources can support IOC research:

- VirusTotal: https://www.virustotal.com/
- AbuseIPDB: https://www.abuseipdb.com/
- URLhaus: https://urlhaus.abuse.ch/
- MalwareBazaar: https://bazaar.abuse.ch/
- MITRE ATT&CK: https://attack.mitre.org/

## 5. IOC Research Methodology

1. Extract relevant IP addresses, domains, file hashes, and process names from telemetry.
2. Identify the source and context of each indicator.
3. Search appropriate public threat-intelligence resources.
4. Review reputation, detection results, associated reports, and timestamps.
5. Compare findings with the original security telemetry.
6. Record confidence and supporting references.
7. Avoid treating a single reputation result as proof of malicious activity.

## 6. IOC Operationalization

Validated indicators can be used to:

- Create SIEM detection searches.
- Enrich security alerts.
- Support endpoint investigations.
- Add appropriate network-blocking controls.
- Improve threat-hunting hypotheses.
- Update detection rules and incident response procedures.

## 7. Limitations

- No external reputation verdict is claimed for the observed indicators in this report.
- The dataset is publicly released attack-simulation telemetry.
- Process names and file paths alone are not proof of malicious activity.
- Indicators must be validated with contextual evidence before blocking or escalation.

## 8. Conclusion

IOC research provides additional context to security alerts and supports better incident investigation.

Cyberion ThreatShield uses observed telemetry, documented evidence, and public threat-intelligence resources to support defensive detection engineering.
