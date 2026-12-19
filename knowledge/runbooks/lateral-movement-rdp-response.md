---
id: lateral-movement-rdp-response
title: Lateral Movement via RDP Response Runbook
source_type: runbook
techniques: [T1021.001, T1078]
tactics: [lateral-movement, defense-evasion]
---

# Lateral Movement via RDP Response Runbook

## When to use

Use the Arclight Logistics lateral movement via RDP response runbook when alerts suggest an attacker is using Remote Desktop Protocol to move between internal machines. Typical triggers include RDP logons (Event ID 4624 with logon type 10) from one workstation to another, first-time RDP access to servers by an account, RDP sessions at unusual hours, and chains where a host that received an RDP session soon starts its own RDP session to another host. This runbook covers Remote Desktop Protocol lateral movement (ATT&CK T1021.001), which almost always involves misused Valid Accounts (T1078). Credential theft such as LSASS Memory dumping (T1003.001) often comes just before.

## Triage steps

When triaging suspected RDP lateral movement at Arclight Logistics, list every RDP session involved, with source host, destination host, account and time, and draw them as a chain. Check whether each source is an approved jump server or help desk system. Confirm whether the accounts used normally perform RDP and whether the owners recognise the sessions. Review each host in the chain for other alerts, such as suspicious PowerShell, LSASS access, new scheduled tasks or newly created accounts. Identify the first host in the chain, since that is usually where the attacker started, and check how it was initially accessed.

## Containment

Containment for RDP lateral movement at Arclight Logistics should be written as recommendations that require analyst approval. Recommend disabling or resetting every account used in the suspicious sessions and revoking their active sessions. Recommend isolating the hosts in the chain with the EDR tool, starting with the first host and any servers holding sensitive data. Recommend temporarily blocking RDP between workstation network segments at the internal firewall. If a domain administrator account was involved, recommend escalating to an enterprise-wide credential reset plan, coordinated with the identity team, because the attacker may hold further credentials.

## Evidence to collect

For an Arclight Logistics RDP lateral movement case, collect Windows Security logs (Event IDs 4624, 4625, 4634 and 4648) and the TerminalServices RemoteConnectionManager and LocalSessionManager logs from every host in the chain. Capture firewall and flow logs for TCP port 3389 between internal hosts. Record the accounts, source addresses and session start and end times in a single timeline. Collect EDR triage packages from each host, including process trees during the RDP sessions and any files created. Note any evidence of credential dumping or new account creation discovered during the investigation.

## Escalation and closure

Escalate an Arclight Logistics RDP lateral movement case to the incident response lead whenever the sessions cannot be explained by an administrator, whenever a server or domain controller is reached, or whenever credential theft is suspected. Close as a false positive only when IT staff confirm the sessions and they match change tickets or support requests; then recommend routing such work through the approved jump servers. For confirmed incidents, document the full chain of hosts, the techniques observed (T1021.001, T1078 and any related techniques), the accounts reset and segmentation improvements recommended.
