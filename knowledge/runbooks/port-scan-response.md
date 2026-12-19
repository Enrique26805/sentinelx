---
id: port-scan-response
title: Port Scan Response Runbook
source_type: runbook
techniques: [T1046]
tactics: [discovery]
---

# Port Scan Response Runbook

## When to use

Use the Arclight Logistics port scan response runbook when network monitoring reports one source address connecting to many ports or many hosts in a short time. Typical triggers include the SIEM rule for more than 100 distinct destination ports or more than 50 distinct internal hosts contacted within ten minutes, intrusion detection signatures for scanning, and firewall logs full of denied connections from one source. This runbook covers Network Service Discovery (ATT&CK T1046). Internal scans from ordinary workstations deserve the most attention, since an attacker inside the network often scans to find servers. Scans from the internet against Arclight's public addresses are common and usually lower priority.

## Triage steps

When triaging a port scan alert at Arclight Logistics, first identify the source address and what device it belongs to, using the asset inventory and DHCP records. Check whether the source is an approved scanner, such as the vulnerability scanner or the asset-inventory tool, and whether the timing matches its schedule. Review which ports and hosts were probed: a focus on 445, 3389, 22 or database ports suggests targeted discovery. Look for other alerts on the source host, such as suspicious PowerShell, new logins or unusual processes. Ask the device owner or responsible team whether the scanning is expected before deciding whether the port scan is benign or malicious.

## Containment

Containment for a port scan at Arclight Logistics should be framed as recommendations that require analyst approval before action. If the scanning host is an ordinary workstation with no business reason to scan, recommend isolating it with the EDR tool and investigating it as a possible compromise. For an external scanner hitting public systems, recommend blocking the source address at the perimeter if the volume is high. If an approved tool is misconfigured and scanning too widely, recommend that the owning team pause it and correct its scope, rather than blocking it outright, so legitimate inventory work is not disrupted.

## Evidence to collect

For an Arclight Logistics port scan case, collect firewall and network flow logs covering the scan window, showing the source address, destination hosts, destination ports and whether connections were allowed or denied. Record intrusion detection alerts and any signature names. Identify the process responsible on the source host using EDR network telemetry, including the executable path, user account and parent process. Capture the asset inventory entry and owner for the source device, and any change tickets or scanner schedules that explain the activity. Note which destination services actually responded, since those are the ones an attacker would target next.

## Escalation and closure

Escalate an Arclight Logistics port scan case to the incident response lead if the source is an unexpected internal workstation, if the responsible process is unknown, or if the scan is followed by logins or connections to the discovered services. Close as a false positive when the scan is traced to an approved tool, and request that the scanner be added to the allowlist or its scope corrected so the alert does not repeat. Close external scans that hit no exposed services as informational. Always record the mapped technique (T1046), the source device and owner, the determination and any tuning or segmentation recommendations.
