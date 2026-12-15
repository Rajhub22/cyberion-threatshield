
# CASE-002: Windows Security Audit Log Cleared

## 1. Case Details

- **Case ID:** CASE-002
- **Related hunt:** HUNT-002
- **Incident type:** Security audit log clearing
- **Severity:** High (initial assessment)
- **MITRE ATT&CK:** T1070.001 — Clear Windows Event Logs
- **Status:** Investigated — authorization not verified
- **Evidence source:** Public OTRF attack-simulation telemetry

## 2. Executive Summary

Analysis of Windows event telemetry identified Event ID 1102 on WORKSTATION5.

The event records that the Windows Security audit log was cleared under the account wardog.

Clearing security logs can be associated with defense evasion because it may remove records needed for an investigation. However, legitimate administrative activity can also produce this event.

The available evidence does not establish malicious intent.

## 3. Evidence and Timeline

**Recorded event time:** 2020-10-18 07:49:39.776

| Field | Evidence |
|---|---|
| Event ID | 1102 |
| Host | WORKSTATION5 |
| Account | wardog |
| Channel | Security |
| Event message | The audit log was cleared |

Only one Event ID 1102 record was identified in the selected dataset.

## 4. Root Cause Assessment

The immediate recorded activity was the clearing of the Windows Security audit log.

The reason for the action cannot be determined from this event alone.

Potential explanations include:
- Authorized administrative maintenance.
- Troubleshooting or log-management activity.
- An attempt to remove evidence of previous activity.

Further context is required to establish the cause.

## 5. Impact Assessment

**Potential impact:**
- Loss of locally retained Security audit records.
- Reduced visibility into previous account and system activity.
- Increased difficulty investigating earlier security events.

**Confirmed impact:** The dataset confirms a log-clearing event but does not establish the extent of missing records or any resulting compromise.

## 6. Detection and Investigation

- Python detection: `scripts/detect_security_log_clearing.py`
- Alert evidence: `incident-reports/security_log_clearing_alerts.csv`
- Sigma rule: `rules/windows_security_log_clearing.yml`
- Splunk query: `rules/windows_security_log_clearing.spl`
- Related hunt: `threat-hunts/HUNT-002-Security-Log-Clearing.md`

One Event ID 1102 event was detected.

## 7. Closure Classification

**Classification:** Suspicious event — authorization unverified.

This case is not classified as a confirmed true positive or false positive because the available telemetry does not establish whether the action was malicious or authorized.

## 8. Recommended Response

1. Preserve centralized copies of relevant Security logs.
2. Confirm whether the account and action were authorized.
3. Review available events before and after the recorded activity.
4. Investigate account activity and administrative change records.
5. Check for additional evidence of log tampering.
6. Improve centralized log forwarding and retention.

## 9. Final Assessment

The investigation identified a Windows Security audit log-clearing event associated with account wardog on WORKSTATION5.

The event is relevant to MITRE ATT&CK T1070.001. However, additional evidence is needed to determine intent and confirm whether a security incident occurred.
