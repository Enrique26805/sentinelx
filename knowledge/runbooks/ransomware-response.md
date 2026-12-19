---
id: ransomware-response
title: Ransomware Response Runbook
source_type: runbook
techniques: [T1486]
tactics: [impact]
---

# Ransomware Response Runbook

## When to use

Use the Arclight Logistics ransomware response runbook when there are signs that files are being encrypted or that encryption is about to begin. Typical triggers include EDR ransomware detections, a single process renaming or rewriting many files quickly, files gaining a new unusual extension, ransom notes appearing in folders, canary file alerts on shared drives, and commands deleting shadow copies or stopping backup services. This runbook covers Data Encrypted for Impact (ATT&CK T1486). Ransomware is the most urgent scenario the Arclight SOC handles, because every minute of delay can mean more encrypted systems and longer disruption to shipping operations.

## Triage steps

When triaging a ransomware alert at Arclight Logistics, act quickly but confirm the basics. Identify the affected hosts, the process and account performing the file changes, and the file shares being touched. Check for ransom notes, new file extensions and deleted shadow copies to confirm genuine encryption rather than a backup or sync tool. Determine how far the activity has spread by searching for the same process name, account and file extension across all endpoints. Check whether the account involved is privileged, since ransomware commonly spreads using stolen admin credentials. Note the earliest signs of compromise to start building a timeline.

## Containment

Containment for ransomware at Arclight Logistics is time-critical, but actions are still recommendations that need analyst approval, ideally from the on-call incident lead. Recommend immediately isolating affected hosts with the EDR tool, leaving them powered on where possible to preserve memory. Recommend disabling the accounts performing encryption and disconnecting affected file shares. Recommend protecting backup systems by isolating them from the network until the threat is understood. If spread is fast, recommend broader network segmentation, such as blocking SMB between segments. Do not recommend paying, contacting the attacker or wiping systems; those decisions belong to management and legal.

## Evidence to collect

For an Arclight Logistics ransomware case, collect a sample ransom note, examples of encrypted file names and extensions, and the path and hash of the encrypting program if found. Export EDR process trees and alerts from affected hosts, and file server audit logs showing which shares and files were modified and when. Capture logs of shadow copy deletion, service stops and security tool tampering. Gather authentication logs to show which accounts the attacker used and from where. Preserve memory images and disk images of key systems where possible, and keep a careful log of every containment action and approval.

## Escalation and closure

Every confirmed ransomware case at Arclight Logistics is escalated immediately to the incident response lead, IT leadership and the crisis management team, who decide on business continuity, legal, insurance and communication steps. Close as a false positive only when the file activity is traced to approved software and no ransom notes or unfamiliar extensions exist. Closure of a real ransomware incident requires confirmation that the attacker's access has been removed, affected systems were rebuilt or restored from clean backups, and credentials were reset. Document the mapped technique (T1486), the related techniques found earlier in the attack chain and lessons learned.
