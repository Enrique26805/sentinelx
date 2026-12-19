# Playbook: Valid account misuse and privilege escalation

**Applies to:** a real account used by someone else, with no failed logins to
warn you (T1078 Valid Accounts), often followed by new accounts (T1136) or new
group memberships (T1098 Account Manipulation).

## 1. Scope
- Compare the login with the user's normal pattern: time of day, day of week,
  source address, systems reached.
- On domain controllers, list accounts created and added to privileged groups.
- Follow any new account: where did it log in afterwards?

## 2. Decide severity
A new member of a privileged group created outside an approved change is **critical**.

## 3. Recommend (request approval for each)
- `disable_account` for the new account and, if confirmed, the misused one.
- `reset_password` for the misused account.
- Review approved changes; if none covers the activity, escalate.

## 4. Watch for false positives
Administrators legitimately work odd hours during maintenance. Confirm with the
person through a trusted channel and check the change calendar.
