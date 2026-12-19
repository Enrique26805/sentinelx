---
id: data-exfiltration-response
title: Data Exfiltration Response Runbook
source_type: runbook
techniques: [T1048, T1041]
tactics: [exfiltration]
---

# Data Exfiltration Response Runbook

## When to use

Use the Arclight Logistics data exfiltration response runbook when network monitoring shows unusually large outbound data transfers that could mean stolen data is leaving the company. Typical triggers include a host sending far more data than its baseline, uploads to first-seen external destinations, outbound file transfer protocols from workstations, large transfers at night or at weekends, and DNS queries with long, random-looking names. This runbook covers Exfiltration Over Alternative Protocol (ATT&CK T1048) and Exfiltration Over C2 Channel (T1041). Data theft is often linked to earlier activity, so check for related alerts on the same host.

## Triage steps

When triaging a possible data exfiltration at Arclight Logistics, identify the internal source host, the user logged in, the external destination and the volume and time of the transfer. Look up the destination's reputation, ownership and whether any other Arclight host has contacted it before. Identify the process responsible using EDR telemetry, and check whether it is approved software such as the backup agent or the managed file transfer service. Look for signs of data staging, such as large archive files created shortly before the upload. Determine what data the host and user can access, especially customer, shipment or finance records, to estimate the potential impact.

## Containment

Containment for suspected data exfiltration at Arclight Logistics must be proposed as recommendations needing analyst approval. If the transfer is ongoing and not explained by approved software, recommend blocking the destination address and domain at the firewall and proxy immediately. Recommend isolating the source host with the EDR tool while preserving it for analysis. If a user account appears to be misused, recommend disabling it and revoking its sessions. Recommend that the data owner and legal or privacy contacts be informed once there is a reasonable belief that sensitive data left the network, rather than waiting for the full investigation.

## Evidence to collect

For an Arclight Logistics data exfiltration case, collect firewall, proxy, flow and DNS logs showing the transfer, including byte counts, protocols, ports, destinations and exact times. Capture the responsible process, its path, hash and user from EDR, along with the process tree. Look for and record staging artifacts such as archive files, their names, sizes and locations. Gather file access logs from file servers or cloud storage showing what data the account touched before the transfer. Save threat intelligence lookups on the destination and document any data owners consulted about the sensitivity of the affected files.

## Escalation and closure

Escalate an Arclight Logistics data exfiltration case to the incident response lead immediately if the destination is unknown or malicious and the data could be sensitive. Legal, privacy and management may need to be involved for notification decisions. Close as a false positive when the transfer is traced to an approved service, such as a backup job or a partner file exchange, and record the details so the destination can be allowlisted. For confirmed exfiltration, document the techniques (T1048 or T1041), the estimated data volume and type, the containment actions approved and the follow-up actions.
