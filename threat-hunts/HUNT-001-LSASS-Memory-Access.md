
# HUNT-001: Suspicious LSASS Memory Access

## 1. Hunt Overview

- **Hunt ID:** HUNT-001
- **Title:** Suspicious LSASS Memory Access via Rundll32
- **Status:** Completed — suspicious activity identified
- **Data source:** OTRF Security-Datasets
- **MITRE ATT&CK:** T1003.001 — LSASS Memory
- **Severity:** High (analytical assessment)

## 2. Hypothesis

An attacker may attempt to access the Windows LSASS process using rundll32.exe and the comsvcs.dll MiniDump functionality to obtain credential material.

## 3. Data Analysed

The investigation used the publicly released OTRF dataset:

`psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json`

The file contained 184 valid JSON events from Windows Security Auditing, Sysmon, and Windows Event Log.

## 4. Investigation Method

The dataset was examined for:
- Sysmon Event ID 10 — Process access.
- Windows Event ID 4688 — Process creation.
- Windows Event ID 4663 — Object access.
- Sysmon Event ID 11 — File creation.

A Python detection script was created to identify Sysmon Event ID 10 events targeting `lsass.exe`.

## 5. Findings

Two LSASS process-access events were detected:

| Source process | Target process | Access mask |
|---|---|---|
| rundll32.exe | lsass.exe | 0x1fffff |
| rundll32.exe | lsass.exe | 0x1410 |

Additional correlated evidence included:
- A process creation event showing rundll32.exe launched through PowerShell with a command line referencing comsvcs.dll and MiniDump.
- An object-access event involving lsass.exe.
- A file-creation event for `lsass-comsvcs.dmp`.

## 6. Detection Implemented

- Python script: `scripts/detect_lsass_access.py`
- Alert output: `incident-reports/lsass_access_alerts.csv`
- Sigma rule: `rules/windows_lsass_process_access.yml`
- Splunk query: `rules/windows_lsass_process_access.spl`

The Sigma rule passed validation with zero errors and zero issues.

## 7. MITRE ATT&CK Mapping

- **Tactic:** Credential Access
- **Technique:** T1003 — OS Credential Dumping
- **Sub-technique:** T1003.001 — LSASS Memory

## 8. Conclusion

The telemetry contains multiple indicators consistent with an LSASS memory-dumping attempt. The combination of process access, command-line evidence, object access, and dump-file creation supports classifying this activity as suspicious.

The available evidence does not independently confirm successful credential extraction. The investigation therefore records suspicious credential-dumping activity rather than claiming verified credential compromise.

## 9. Recommended Response

1. Isolate the affected endpoint according to incident-response policy.
2. Preserve relevant endpoint and security logs.
3. Investigate the process tree and associated user account.
4. Review other endpoints for similar activity.
5. Follow credential-reset procedures if compromise is confirmed.
6. Document findings and close the incident after investigation.
