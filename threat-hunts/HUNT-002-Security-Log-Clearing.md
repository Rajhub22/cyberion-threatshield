
# HUNT-002: Windows Security Audit Log Clearing

## 1. Hunt Overview

- **Hunt ID:** HUNT-002
- **Title:** Suspicious Windows Security Log Clearing
- **Status:** Completed — suspicious event identified
- **Data source:** OTRF Security-Datasets
- **MITRE ATT&CK:** T1070.001 — Clear Windows Event Logs
- **Severity:** High (analytical assessment)

## 2. Hypothesis

An attacker may clear the Windows Security audit log to remove evidence of suspicious activity and make incident investigation more difficult.

## 3. Data Analysed

Dataset:
`psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json`

The dataset contained 184 valid Windows telemetry events.

## 4. Investigation Method

The investigation searched for Windows Event ID 1102, which records the clearing of the Security audit log.

A Python script was developed to identify this event and generate an alert report.

## 5. Findings

One Event ID 1102 record was identified.

| Field | Observed value |
|---|---|
| Event ID | 1102 |
| Hostname | WORKSTATION5 |
| Account | wardog |
| Channel | Security |
| Time | 2020-10-18 07:49:39.776 |
| Event message | The audit log was cleared |

## 6. Detection Implemented

- Python script: `scripts/detect_security_log_clearing.py`
- Alert report: `incident-reports/security_log_clearing_alerts.csv`
- Sigma rule: `rules/windows_security_log_clearing.yml`
- Splunk query: `rules/windows_security_log_clearing.spl`

The Sigma rule passed validation with zero errors and zero issues.

## 7. MITRE ATT&CK Mapping

- **Tactic:** Defense Evasion
- **Technique:** T1070 — Indicator Removal
- **Sub-technique:** T1070.001 — Clear Windows Event Logs

## 8. False-Positive Considerations

Legitimate administrators may clear audit logs during approved maintenance or troubleshooting.

The event alone does not prove malicious intent. Account authorization, surrounding activity, maintenance records, and other endpoint telemetry should be investigated.

## 9. Conclusion

The dataset confirms that the Security audit log was cleared on WORKSTATION5 under the account wardog.

This is a security-relevant event consistent with the behavior described by MITRE ATT&CK T1070.001. However, the available evidence does not establish who initiated the action or whether it was malicious.

Further investigation is required before classifying it as a confirmed security incident.

## 10. Recommended Actions

1. Preserve available endpoint and event-forwarding records.
2. Verify whether the log-clearing action was authorized.
3. Review activity associated with the account.
4. Check for missing event records and other signs of tampering.
5. Ensure Security logs are forwarded to a centralized monitoring system.
6. Document the final investigation and closure decision.
