# Playbook: Data exfiltration

**Applies to:** data copied out of the company (T1567.002 Exfiltration to Cloud
Storage, T1041 Exfiltration Over C2 Channel).

## 1. Scope
- Identify the uploading host and the destination; total the bytes sent.
- Find where the data came from (for example large reads from a file server just
  before the upload) and which folders were involved.
- Find the account and session that ran the copy tool, and how that session started.

## 2. Decide severity
Confirmed large upload of business data to an unknown or malicious destination is
**critical**. Note legal and privacy duties: a person, not SentinelX, decides on
notification.

## 3. Recommend (request approval for each)
- `block_ip` / `block_domain` for the destination.
- `isolate_host` for the uploading host.
- `disable_account` for the account used.

## 4. Watch for false positives
Backups and approved sync tools also move large amounts of data. Check approved
changes and the destination's reputation before concluding.
