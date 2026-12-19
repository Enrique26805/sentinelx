---
id: password-spray-response
title: Password Spray Response Runbook
source_type: runbook
techniques: [T1110.003, T1078]
tactics: [credential-access, initial-access]
---

# Password Spray Response Runbook

## When to use

Use the Arclight Logistics password spray response runbook when failed logins are spread across many different user accounts, usually with only one or two failures per account, coming from a single source address or a small group of addresses. Typical triggers include the SIEM rule for more than 20 distinct usernames failing from one IP within 30 minutes, cloud identity provider risk alerts, or many "unknown user" errors at the VPN gateway. This runbook covers Password Spraying (ATT&CK T1110.003). Any successful login during a spray must be handled as a possible Valid Accounts compromise (T1078). For many failures against a single account, use the brute force response runbook instead.

## Triage steps

When triaging a password spray alert at Arclight Logistics, list every username targeted and separate real accounts from non-existent ones, since invalid names suggest the attacker used a guessed list. Identify the source IP addresses, their reputation and location, and whether they belong to Arclight's own office gateways or proxy. Note the service targeted, such as VPN, webmail or single sign-on. Then search carefully for any successful logins from the spraying sources during or after the spray window. For each success, check the account's privileges and what it accessed. Rule out benign causes, such as a misconfigured application failing for many users at once after a recent change.

## Containment

Containment for a password spray at Arclight Logistics should be written as recommendations, each needing analyst approval before action. Recommend blocking the spraying IP addresses at the perimeter and in the identity provider's conditional access policy. For any account that logged in successfully from a spraying source, recommend forcing a password reset, revoking all active sessions and tokens, and reviewing or re-registering MFA methods. If the spray targeted legacy authentication protocols, recommend disabling them for affected users. Recommend a company-wide reminder about passphrase guidance only after the immediate risk is handled, so that the attacker is not tipped off before accounts are secured.

## Evidence to collect

For an Arclight Logistics password spray case, collect the authentication logs from every targeted service for the full spray window, including both failures and successes. Build a list of targeted usernames, marking which exist, which are privileged and which logged in successfully. Record the source IP addresses, user agents and client applications, along with reputation data. For any successful login, capture the session details and a record of everything the account did afterwards, such as mailbox access, file downloads or new MFA device registrations. Save the SIEM queries and their exports, and note the times containment actions were approved and taken.

## Escalation and closure

Escalate an Arclight Logistics password spray case to the incident response lead immediately if any account logged in successfully from a spraying source, or if privileged accounts were targeted. Involve the identity team for resets and policy changes. Close the case as an unsuccessful attack when no logins succeeded and the sources are blocked, noting the number of accounts targeted. Close as a false positive when the failures were caused by an internal misconfiguration, and record the fix. Always document the mapped technique (T1110.003, plus T1078 for any compromise), the list of affected accounts and recommendations such as banned-password list updates.
