# Retrieval evaluation

Generated 2026-12-19 by `uv run --locked python -m sentinelx.rag evaluate`, with 30 test queries and the `lsa-tfidf-svd` embedder. Rerun the command to reproduce.

| Search | hit@1 | hit@3 | recall@5 | MRR |
| --- | --- | --- | --- | --- |
| hybrid | 0.8 | 0.867 | 0.87 | 0.848 |
| dense | 0.767 | 0.833 | 0.893 | 0.832 |
| sparse | 0.8 | 0.867 | 0.88 | 0.849 |
| hybrid (no rerank) | 0.767 | 0.867 | 0.848 | 0.831 |

## Queries with no relevant document in the top 3

- **hybrid:** "attacker logs in with a real employee's stolen password"; "Word document macro launched a script that downloaded a file"; "should we isolate the host before collecting memory during ransomware"; "admin credentials used at 3 am on a weekend from a new IP"
- **dense:** "dozens of wrong passwords for one user from the same address"; "attacker logs in with a real employee's stolen password"; "Word document macro launched a script that downloaded a file"; "should we isolate the host before collecting memory during ransomware"; "admin credentials used at 3 am on a weekend from a new IP"
- **sparse:** "attacker logs in with a real employee's stolen password"; "Word document macro launched a script that downloaded a file"; "should we isolate the host before collecting memory during ransomware"; "admin credentials used at 3 am on a weekend from a new IP"
- **hybrid (no rerank):** "attacker logs in with a real employee's stolen password"; "Word document macro launched a script that downloaded a file"; "should we isolate the host before collecting memory during ransomware"; "admin credentials used at 3 am on a weekend from a new IP"
