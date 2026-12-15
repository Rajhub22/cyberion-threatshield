
# Playbook 001: Suspected Credential Compromise

## 1. Purpose

This playbook provides a structured response procedure for investigating suspected credential compromise, including suspicious LSASS memory access and potential credential dumping.

## 2. Trigger Conditions

Start this playbook when one or more of the following are detected:

- Suspicious access to lsass.exe.
- rundll32.exe accessing LSASS with suspicious call traces.
- Command-line activity referencing comsvcs.dll and MiniDump.
- Unexpected LSASS dump-file creation.
- Suspicious authentication activity involving potentially compromised accounts.

## 3. Initial Investigation

1. Identify the affected hostname and user account.
2. Record the alert timestamp and detection source.
3. Examine Windows Security and Sysmon events.
4. Review the process tree and parent-child relationships.
5. Correlate process-access and file-creation events.
6. Check for unusual authentication activity.

## 4. Evidence Collection

Preserve:

- Windows Security event logs.
- Sysmon process-access events.
- Process creation records.
- Relevant file metadata.
- Account authentication records.
- Detection alerts and investigation notes.

Maintain timestamps and document evidence sources.

## 5. Containment

If compromise is reasonably suspected:

1. Coordinate endpoint isolation with the incident-response team.
2. Disable or restrict affected accounts when authorized.
3. Revoke active sessions and authentication tokens where applicable.
4. Prevent further unauthorized access.
5. Preserve forensic evidence before remediation where possible.

## 6. Eradication and Recovery

1. Remove unauthorized tools and persistence mechanisms.
2. Reset affected credentials through approved procedures.
3. Review privileged account access.
4. Restore affected systems from trusted sources if required.
5. Apply relevant security updates.
6. Monitor the endpoint for recurring suspicious activity.

## 7. Communication

Notify:
- SOC team lead.
- Incident-response team.
- System owner.
- Identity and access management team, when required.

Communications should include affected assets, evidence, potential impact, containment actions, and current investigation status.

## 8. Closure Criteria

Close the case when:

- The investigation is complete.
- Evidence has been preserved.
- Required containment and recovery actions are completed.
- A closure classification is documented.
- Lessons learned and detection improvements are recorded.

## 9. Related Project Evidence

- Threat hunt: HUNT-001
- Incident case: CASE-001
- Detection script: scripts/detect_lsass_access.py
- Sigma rule: rules/windows_lsass_process_access.yml

## 10. Important Note

Do not classify suspicious LSASS access as confirmed credential compromise without sufficient supporting evidence.
