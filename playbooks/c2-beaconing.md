
# Playbook 003: Suspected Command and Control Beaconing

## 1. Purpose

This playbook provides a response procedure for investigating suspicious recurring outbound network connections that may indicate Command and Control (C2) communication.

## 2. Trigger Conditions

Start this playbook when detecting:

- Repeated outbound connections at regular intervals.
- Connections to unusual or suspicious external destinations.
- Unexpected DNS queries.
- Unusual communication from endpoints to unknown servers.
- Repeated connections to known malicious indicators.
- Suspicious network activity from an unexpected process.

## 3. Initial Investigation

1. Identify the affected hostname and user.
2. Record the destination IP address, domain, and port.
3. Examine connection timestamps and frequency.
4. Identify the process responsible for network communication.
5. Review DNS query history.
6. Compare destinations with trusted threat-intelligence sources.
7. Determine whether the connection is expected business activity.

## 4. Evidence Collection

Preserve:

- Firewall and proxy logs.
- DNS query records.
- Sysmon network connection events.
- Endpoint process information.
- Relevant packet captures, where available.
- Threat-intelligence research notes.
- Detection alerts and timestamps.

## 5. Containment

When malicious C2 activity is reasonably suspected:

1. Coordinate isolation of the affected endpoint.
2. Block confirmed malicious destinations through approved security controls.
3. Restrict suspicious outbound network communication.
4. Preserve endpoint and network evidence.
5. Protect potentially compromised accounts.
6. Coordinate containment with network and incident-response teams.

## 6. Eradication and Recovery

1. Identify and remove unauthorized software or persistence.
2. Investigate related processes and scheduled tasks.
3. Reset affected credentials if compromise is suspected or confirmed.
4. Restore affected systems from trusted backups where necessary.
5. Review firewall and endpoint security controls.
6. Monitor for recurring communication attempts.

## 7. Communication

Notify:
- SOC team lead.
- Incident-response team.
- Network security team.
- System owner.
- Relevant business stakeholders.

Report affected endpoints, suspicious destinations, observed connection patterns, potential impact, and response actions.

## 8. Closure Criteria

Close the investigation when:

- Suspicious communication has been investigated.
- Malicious destinations have been validated where possible.
- Containment and recovery actions are complete.
- Evidence is preserved.
- The final classification and lessons learned are documented.

## 9. Related MITRE ATT&CK Techniques

- T1071 — Application Layer Protocol
- T1071.001 — Web Protocols
- T1573 — Encrypted Channel

## 10. Important Note

Repeated outbound connections alone do not prove C2 activity. Investigate process context, destination reputation, timing, and business purpose before classifying an alert as malicious.
