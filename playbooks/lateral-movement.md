
# Playbook 002: Suspected Lateral Movement

## 1. Purpose

This playbook describes how SOC analysts should investigate and respond to suspicious remote access or movement between systems within an environment.

## 2. Trigger Conditions

Start this playbook when detecting:

- Unexpected remote logons.
- Suspicious use of Remote Desktop Protocol (RDP).
- Unusual Windows remote service activity.
- Unexpected administrative share access.
- Unusual authentication between multiple endpoints.
- Suspicious service creation on remote systems.

## 3. Initial Investigation

1. Identify the source and destination hosts.
2. Identify the account involved.
3. Record timestamps and authentication events.
4. Examine Windows Security logon events, including Event IDs 4624 and 4625.
5. Review service creation events, including Event ID 7045 where available.
6. Correlate activity across affected systems.
7. Compare activity with approved administration and maintenance records.

## 4. Evidence Collection

Preserve:

- Windows Security logs.
- Sysmon process and network events.
- Remote logon records.
- Service creation records.
- Relevant authentication information.
- Endpoint detection alerts.
- Network connection records.

## 5. Containment

When unauthorized lateral movement is reasonably suspected:

1. Coordinate isolation of affected endpoints.
2. Restrict suspicious accounts and remote sessions.
3. Disable unauthorized remote access where appropriate.
4. Apply network segmentation controls.
5. Protect privileged accounts.
6. Preserve evidence before making major system changes.

## 6. Eradication and Recovery

1. Remove unauthorized services or persistence mechanisms.
2. Reset compromised credentials.
3. Review privileged access permissions.
4. Restore affected systems if necessary.
5. Apply security updates.
6. Monitor for repeated remote access attempts.

## 7. Communication

Notify:
- SOC team lead.
- Incident-response team.
- Network operations team.
- System owners.
- Identity and access management team.

Document affected systems, accounts, evidence, containment actions, and business impact.

## 8. Closure Criteria

Close the investigation when:

- The source and destination systems have been assessed.
- Unauthorized access has been contained.
- Evidence has been preserved.
- Recovery actions are completed.
- The final classification is documented.

## 9. Related MITRE ATT&CK Techniques

- T1021 — Remote Services
- T1021.001 — Remote Desktop Protocol
- T1021.002 — SMB/Windows Admin Shares

## 10. Important Note

Remote administration is not automatically malicious. Validate activity against approved administration practices before classifying it as an incident.
