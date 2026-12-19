# Playbook: Brute force and password spraying

**Applies to:** many failed logins from one source (ATT&CK T1110.001 Password
Guessing, T1110.003 Password Spraying), especially when a success follows.

## 1. Scope
- List every account the source tried and every outcome (SIEM: `correlate_ip_activity`).
- Note whether any login **succeeded** after failures. That changes the case from
  "attempted" to "possible account compromise" (T1078 Valid Accounts).
- Check the source's reputation and whether other company systems saw it.

## 2. Decide severity
- Failures only, no success: usually **medium/high** (an attempt).
- Success after failures: **critical** until proven otherwise.

## 3. Investigate a successful login
- What did the account do next? Check endpoint activity for the user and any host
  the session reached, and network traffic from the session's address.
- Did the real user log in from their usual place at that time? Contact them through
  a trusted channel, never by replying to the suspicious session.

## 4. Recommend (request approval for each)
- `reset_password` for any account that may be compromised.
- `block_ip` for the attacking source at the VPN or firewall.
- `disable_account` if the account shows post-login activity.

## 5. Watch for false positives
Shared office or VPN addresses can make a wave of typos look like spraying. A user
with a stale saved password on a phone produces many failures from one address.
