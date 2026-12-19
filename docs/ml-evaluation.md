# Anomaly detection evaluation

Generated 2026-12-19 by `uv run --locked python -m sentinelx.ml evaluate`. Every number below comes from that command on the synthetic lab; rerun it to reproduce.

- Training: 1472 baseline windows (2026-08-10T03:00:00Z to 2026-10-02T11:00:00Z), no labels used.
- Test: the lab week, 197 windows, of which 10 contain attack events.
- Threshold: anomaly score >= 0.662 (the 99.0th percentile of baseline scores).

## Window-level metrics

| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR | FNR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| isolation_forest | 10 | 2 | 0 | 185 | 0.8333 | 1.0 | 0.9091 | 0.0107 | 0.0 |
| isolation_forest_baseline_only | 4 | 3 | 6 | 184 | 0.5714 | 0.4 | 0.4706 | 0.016 | 0.6 |
| threshold_rules | 5 | 0 | 5 | 187 | 1.0 | 0.5 | 0.6667 | 0.0 | 0.5 |
| existing_login_rules | 2 | 0 | 8 | 187 | 1.0 | 0.2 | 0.3333 | 0.0 | 0.8 |

Isolation Forest ranking quality (threshold-free): ROC AUC 0.9984, average precision 0.9733.

## Scenarios

| Scenario | Label | isolation_forest | isolation_forest_baseline_only | threshold_rules | existing_login_rules |
| --- | --- | --- | --- | --- | --- |
| brute_force | malicious | flagged 1/1, 16.0 min | flagged 1/1, 16.0 min | flagged 1/1, 16.0 min | flagged 1/1, 16.0 min |
| post_compromise_exfiltration | malicious | flagged 3/3, 12.5 min | flagged 2/3, 12.5 min | flagged 2/3, 12.5 min | missed |
| password_spray | malicious | flagged 1/1, 60.0 min | missed | flagged 1/1, 60.0 min | flagged 1/1, 60.0 min |
| phishing_malware | malicious | flagged 1/1, 50.0 min | missed | missed | missed |
| credential_misuse | malicious | flagged 3/3, 30.0 min | flagged 1/3, 30.0 min | flagged 1/3, 30.0 min | missed |
| injection_probe | suspicious | flagged 1/1, 60.0 min | missed | missed | missed |
| authorised_vuln_scan | benign | flagged 1/1, 60.0 min | not flagged (good) | not flagged (good) | not flagged (good) |
| benign_travel | benign | flagged 1/1, 10.0 min | flagged 1/1, 10.0 min | not flagged (good) | not flagged (good) |

Latency is from the scenario's first event to the end of the first flagged hour, because a window is scored when its hour closes.

## Most unusual windows

| Entity | Hour (UTC) | Score | Flagged | Scenario | Top features |
| --- | --- | --- | --- | --- | --- |
| 203.0.113.45 | 2026-10-07T20:00:00Z | 0.7775 | yes | brute_force | auth_failures, off_hours_fraction, new_user_source_pairs |
| 10.10.200.15 | 2026-10-07T20:00:00Z | 0.7692 | yes | post_compromise_exfiltration | off_hours_fraction, new_user_source_pairs, new_destinations |
| 10.10.4.21 | 2026-10-07T20:00:00Z | 0.7379 | yes | post_compromise_exfiltration | off_hours_fraction, admin_tool_starts, new_destinations |
| 203.0.113.77 | 2026-10-09T18:00:00Z | 0.7347 | yes | password_spray | auth_failures, off_hours_fraction, distinct_users |
| 10.10.4.55 | 2026-10-08T06:00:00Z | 0.7047 | yes | phishing_malware | new_destinations, admin_tool_starts, file_creates |
| 10.10.1.10 | 2026-10-10T21:00:00Z | 0.704 | yes | credential_misuse | off_hours_fraction, log_bytes_out, admin_tool_starts |
| 10.10.200.22 | 2026-10-10T21:00:00Z | 0.7018 | yes | credential_misuse | off_hours_fraction, new_user_source_pairs, distinct_users |
| 192.0.2.50 | 2026-10-10T21:00:00Z | 0.6981 | yes | credential_misuse | off_hours_fraction, new_user_source_pairs, distinct_users |
| 10.10.1.5 | 2026-10-08T10:00:00Z | 0.6941 | yes | authorised_vuln_scan | new_destinations, unexpected_port_flows, distinct_dst_ports |
| 203.0.113.99 | 2026-10-09T13:00:00Z | 0.678 | yes | injection_probe | auth_failures, distinct_users, log_bytes_out |
| 198.51.100.40 | 2026-10-06T04:00:00Z | 0.6652 | yes | benign_travel | new_user_source_pairs, distinct_users, log_bytes_out |
| 10.10.4.21 | 2026-10-07T21:00:00Z | 0.6637 | yes | post_compromise_exfiltration | off_hours_fraction, new_destinations, log_bytes_out |
| 10.10.4.70 | 2026-10-07T03:00:00Z | 0.6619 | no | (none) | auth_failures, distinct_users, distinct_dst_ports |
| 10.10.4.70 | 2026-10-09T04:00:00Z | 0.6553 | no | (none) | auth_failures, distinct_users, distinct_dst_ports |
| 198.51.100.15 | 2026-10-08T04:00:00Z | 0.6434 | no | (none) | auth_failures, distinct_users, log_bytes_out |
