
# CASE-001: Suspected LSASS Credential Dumping

## 1. Case Details

- **Case ID:** CASE-001
- **Related hunt:** HUNT-001
- **Incident type:** Suspected credential dumping
- **Severity:** High
- **MITRE ATT&CK:** T1003.001 — LSASS Memory
- **Status:** Investigated — suspicious activity identified
- **Evidence source:** Public OTRF attack-simulation telemetry

## 2. Executive Summary

Analysis of Windows security telemetry identified suspicious access to the LSASS process by rundll32.exe.

Related events included process creation involving comsvcs.dll and MiniDump, access to the LSASS process, and creation of a dump file.

These observations are consistent with an attempted LSASS memory-dumping activity.

Successful credential extraction has not been independently verified.

## 3. Evidence and Timeline

**Dataset date:** 18 October 2020

| Evidence | Observation |
|---|---|
| 4688 | rundll32.exe process creation with comsvcs.dll and MiniDump in command line |
| 4663 | rundll32.exe accessed lsass.exe |
| Sysmon 10 | rundll32.exe accessed lsass.exe with access masks 0x1fffff and 0x1410 |
| Sysmon 11 | Creation of lsass-comsvcs.dmp |

The two Sysmon process-access timestamps were:
- 2020-10-18 23:50:05.963
- 2020-10-18 23:50:05.994

The timestamps above are retained as recorded in the dataset. They are not a complete incident timeline.

## 4. Root Cause Assessment

The observed process and command-line evidence suggests that rundll32.exe was used with comsvcs.dll to attempt an LSASS memory dump.

The precise initial access method and responsible actor cannot be determined from the available dataset alone.

## 5. Impact Assessment

**Potential impact:**
- Exposure of credential material stored in LSASS memory.
- Possible compromise of accounts associated with the endpoint.
- Potential opportunity for subsequent unauthorized access.

**Confirmed impact:** Successful credential extraction or account compromise was not established by this dataset.

## 6. Detection and Investigation

- Python detection: `scripts/detect_lsass_access.py`
- Alert evidence: `incident-reports/lsass_access_alerts.csv`
- Sigma rule: `rules/windows_lsass_process_access.yml`
- Splunk query: `rules/windows_lsass_process_access.spl`
- Related hunt: `threat-hunts/HUNT-001-LSASS-Memory-Access.md`

Two Sysmon LSASS access events were identified by the Python detection script.

## 7. Closure Classification

**Classification:** Suspicious activity — further validation required.

This is not recorded as a confirmed true positive because successful credential dumping and credential compromise have not been independently verified.

## 8. Recommended Response

1. Preserve endpoint logs and relevant forensic evidence.
2. Isolate the affected endpoint if an active compromise is suspected.
3. Investigate the process tree and account activity.
4. Check for similar LSASS access on other endpoints.
5. Reset affected credentials if compromise is confirmed.
6. Document remediation and recovery actions.

## 9. Final Assessment

The available telemetry provides strong indicators of suspected LSASS memory-dumping activity. The case demonstrates how multiple Windows event sources can be correlated to investigate a credential-access technique.

Further forensic validation would be required before declaring credential compromise confirmed.
