# Playbook: Phishing and malware execution

**Applies to:** a user opened a malicious attachment or link (T1566.001
Spearphishing Attachment, T1204.002 Malicious File), often followed by a script
(T1059.001 PowerShell), persistence (T1547.001 Run Keys) and command and control
(T1071.001 Web Protocols).

## 1. Scope
- Build the process chain on the host: mail client -> document -> shell -> download.
- Collect file hashes of anything written or run, and check them with threat intelligence.
- Look for regular, small outbound connections (beaconing) from the host.
- Search other hosts for the same hash, domain or IP to find more victims.

## 2. Decide severity
- Malicious file executed with network contact: **critical**.
- Document opened but nothing executed: **medium**.

## 3. Recommend (request approval for each)
- `isolate_host` to cut the malware off from its controller.
- `quarantine_file` for the dropped file.
- `block_domain` / `block_ip` for the delivery site and controller.
- `reset_password` for the user, since malware often steals saved credentials.

## 4. Preserve evidence
Record hashes, paths, command lines and times before anything is cleaned up.
