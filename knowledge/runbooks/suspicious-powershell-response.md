---
id: suspicious-powershell-response
title: Suspicious PowerShell Response Runbook
source_type: runbook
techniques: [T1059.001, T1566.001, T1071.001]
tactics: [execution, initial-access, command-and-control]
---

# Suspicious PowerShell Response Runbook

## When to use

Use the Arclight Logistics suspicious PowerShell response runbook when an alert reports unusual PowerShell activity on a workstation or server. Typical triggers include PowerShell launched by Word, Excel, Outlook or a browser, command lines with encoded commands or hidden window settings, script block logs (Event ID 4104) containing download or in-memory execution functions, and EDR detections for malicious scripts. This runbook covers PowerShell abuse (ATT&CK T1059.001), which at Arclight is most often seen after a Spearphishing Attachment (T1566.001) is opened. If the PowerShell process then contacts an external server repeatedly, also consider command-and-control over Web Protocols (T1071.001).

## Triage steps

When triaging a suspicious PowerShell alert at Arclight Logistics, start with the host, the user and the full command line. Decode any base64-encoded command in a safe analysis tool and read the script block logs to see what actually ran. Check the parent process: PowerShell started by an Office application or email client points strongly to phishing. Look for recent emails with attachments delivered to the user. Review network logs for connections the PowerShell process made, and note any downloaded files. Compare against Arclight's known management tools, such as the software deployment agent, to rule out legitimate automation. Decide whether the script downloaded or ran additional code.

## Containment

Containment for suspicious PowerShell at Arclight Logistics must be presented as recommendations requiring analyst approval. If the script is confirmed or strongly suspected to be malicious, recommend isolating the host from the network with the EDR tool while keeping it powered on to preserve memory evidence. Recommend blocking any external domains or IP addresses the script contacted at the proxy and firewall. Recommend resetting the user's password if credential theft is possible, and searching for and removing copies of the phishing email from other mailboxes. Do not recommend wiping the machine until evidence has been collected and the incident lead agrees.

## Evidence to collect

For an Arclight Logistics suspicious PowerShell case, collect the full process tree, including the parent and any child processes, with command lines and timestamps. Export PowerShell script block and module logs from the host, and the decoded script content. Capture proxy and DNS logs showing any downloads or callbacks, with destination domains and IP addresses. If a phishing email was involved, save the message headers, sender details and a hash of the attachment taken from the mail gateway. Where policy allows, collect a memory image and a triage package from the EDR tool before any cleanup.

## Escalation and closure

Escalate an Arclight Logistics suspicious PowerShell case to the incident response lead if the script downloaded or executed further code, made repeated outbound connections, or ran on a sensitive system such as a finance workstation or domain controller. Close as a false positive only when the activity is traced to an approved Arclight tool or administrator, and record the details so the alert can be tuned. When closing a true positive, document the techniques observed (T1059.001, plus T1566.001 or T1071.001 where relevant), the containment actions approved, the indicators blocked and confirmation that the host was cleaned or reimaged.
