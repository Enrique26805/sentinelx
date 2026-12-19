---
id: brute-force-response
title: Brute Force Response Runbook
source_type: runbook
techniques: [T1110.001, T1078]
tactics: [credential-access, initial-access]
---

# Brute Force Response Runbook

## When to use

Use the Arclight Logistics brute force response runbook when an alert shows many failed logins against one account, or a few accounts, from the same source. Typical triggers are the SIEM rule for more than 10 failed logins in 5 minutes on the VPN gateway, webmail, or a domain controller (Windows Event IDs 4625, 4771 or 4776), and account lockout alerts (Event ID 4740). This runbook covers password guessing (ATT&CK T1110.001). If the failures are spread thinly across many different accounts, use the password spray response runbook instead. If a successful login follows the failures, treat the case as a possible Valid Accounts compromise (T1078) and raise its priority.

## Triage steps

When triaging a brute force alert at Arclight Logistics, first identify the targeted account, the source IP address and the service under attack. Check whether the source IP is internal (10.10.x.x) or external, and look up its reputation and geolocation. Count the failures and note the time range. Most importantly, search for any successful login for the same account after the failures, from the same IP or a new one. Check whether the account is privileged, a service account or a normal user. Ask whether the user recently changed their password, since an old password saved on a phone can cause repeated failures. Decide whether the activity is benign, an unsuccessful attack, or a likely compromise.

## Containment

Containment for a brute force attack at Arclight Logistics should be proposed as recommendations, and each action needs analyst approval before it is carried out. If the attack is ongoing from an external address, recommend blocking the source IP at the VPN or perimeter firewall. If a successful login followed the failures, recommend disabling the account or forcing a password reset, revoking active VPN and email sessions, and re-registering the user's multi-factor authentication. If the account is privileged, recommend escalating containment to the identity team immediately. Avoid permanently locking shared service accounts without checking with the owning team, because that can break business systems.

## Evidence to collect

For an Arclight Logistics brute force case, collect the raw authentication logs covering the attack window, including failed and successful events from the VPN gateway, domain controllers and any affected cloud services. Record the source IP addresses with reputation and geolocation results, the targeted usernames, the number of attempts and the first and last timestamps. If a login succeeded, capture the session details: the time, the assigned VPN address, the device or user agent, and everything the session accessed afterwards. Save screenshots or exports of the SIEM search used. Note any lockout events and the user's confirmation or denial of the activity.

## Escalation and closure

Escalate an Arclight Logistics brute force case to the incident response lead if any login succeeded without the user's confirmation, if a privileged or service account was targeted, or if the same source is attacking multiple services. Escalate to the identity team for account resets. Close the case as a false positive when the source is a known device with a stale saved password, and ask the user to update it. Close as an unsuccessful attack when no login succeeded and the source is blocked. In every case, record the outcome, the mapped technique (T1110.001, and T1078 if a login succeeded) and any tuning ideas for the alert rule.
