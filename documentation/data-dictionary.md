
# Cyberion ThreatShield — Telemetry Data Dictionary

## 1. Purpose

This document describes the Windows telemetry fields used by Cyberion ThreatShield to investigate suspicious authentication, process access, and security log activity.

## 2. Telemetry Sources

| Source | Description | Observed provider |
|---|---|---|
| Windows Sysmon | Process creation, process access, file creation and registry activity | Microsoft-Windows-Sysmon |
| Windows Security Auditing | Authentication, process and object access events | Microsoft-Windows-Security-Auditing |
| Windows Event Log | Windows event-log service and audit-log activity | Microsoft-Windows-Eventlog |

These sources were identified in the OTRF sample dataset used for this project.

## 3. Important Event IDs

| Event ID | Source | Purpose |
|---|---|---|
| 1 | Sysmon | Process creation |
| 10 | Sysmon | Process access |
| 11 | Sysmon | File creation |
| 12–13 | Sysmon | Registry object/value activity |
| 4688 | Security Auditing | Process creation |
| 4663 | Security Auditing | Object access |
| 4689 | Security Auditing | Process termination |
| 1102 | Windows Event Log | Security audit log cleared |

## 4. Field Dictionary

| Field | Meaning | Investigation use |
|---|---|---|
| EventID | Numeric Windows event identifier | Identify event type |
| SourceName | Event provider name | Identify telemetry source |
| TimeCreated | Event timestamp | Build incident timeline |
| Hostname | Computer that generated the event | Identify affected host |
| Channel | Windows event channel | Identify log category |
| Image | Executable associated with a Sysmon event | Investigate process activity |
| SourceImage | Process requesting access | Identify initiating process |
| TargetImage | Process being accessed | Identify targeted process |
| TargetFilename | File created or accessed | Investigate suspicious files |
| CallTrace | Process-access call trace | Identify related modules |
| CommandLine | Process command line | Understand process execution |
| GrantedAccess | Access rights requested or granted | Investigate process access |
| IpAddress | Source IP in authentication events | Group failed logons |
| TargetUserName | Account targeted by authentication activity | Investigate account attacks |

Field availability depends on the event type and telemetry source.

## 5. Relevant Detection Use Cases

### A. Brute-force authentication

- Event ID: 4625
- Important fields: TimeCreated, IpAddress, TargetUserName, Computer
- Detection: Repeated failed logons within a defined time window.

### B. Suspicious LSASS access

- Event ID: Sysmon 10
- Important fields: SourceImage, TargetImage, GrantedAccess, CallTrace
- Detection: Investigate unexpected process access to lsass.exe.

### C. Security audit log clearing

- Event ID: 1102
- Important fields: TimeCreated, Hostname, Channel, event message
- Detection: Alert when the Windows Security audit log is cleared.

## 6. Data Limitations

- The OTRF dataset is a public attack-simulation sample, not production client telemetry.
- Not every field is present in every event.
- The sample contains multiple Windows event providers but does not represent every possible Windows logging source.
- Event interpretation requires correlation with other evidence.

## 7. Conclusion

The data dictionary provides a common reference for interpreting Windows telemetry, developing Sigma rules, performing threat hunts, and investigating security alerts.
