"""Retrieval evaluation: does the right document come back?

Each test query lists the documents an analyst would want for it. Most
queries describe behaviour in plain words, without the document's title, so
they test meaning rather than copy-paste matching. The questions were written
before tuning, and the same set scores every search mode.

Metrics (computed per query, then averaged; a document counts once even if
several of its chunks are returned):
  hit@1     - is the first result from a relevant document?
  hit@3     - is any of the first three?
  recall@5  - what share of the relevant documents appear in the first five?
  MRR       - mean reciprocal rank: 1 / position of the first relevant result
"""

from datetime import datetime
from typing import Any

from sentinelx.rag.store import SEARCH_MODES, KnowledgeBase

EVAL_QUERIES: list[dict[str, Any]] = [
    {
        "query": "dozens of wrong passwords for one user from the same address",
        "relevant": ["T1110.001", "brute-force-response", "playbook-brute_force"],
    },
    {
        "query": "one common password tried once against lots of different accounts",
        "relevant": ["T1110.003", "password-spray-response"],
    },
    {
        "query": "attacker logs in with a real employee's stolen password",
        "relevant": ["T1078", "playbook-credential_misuse"],
    },
    {
        "query": "a login that succeeded right after a burst of failures",
        "relevant": ["T1110.001", "brute-force-response", "INC-2026-001", "playbook-brute_force"],
    },
    {
        "query": "a server probing many ports on many internal hosts",
        "relevant": ["T1046", "port-scan-response", "INC-2026-004"],
    },
    {"query": "scanner turned out to be our own inventory tool", "relevant": ["INC-2026-004"]},
    {
        "query": "someone hopping between machines over remote desktop",
        "relevant": ["T1021.001", "lateral-movement-rdp-response", "INC-2026-006"],
    },
    {
        "query": "powershell started with a base64 encoded command",
        "relevant": ["T1059.001", "suspicious-powershell-response", "INC-2026-003"],
    },
    {
        "query": "Word document macro launched a script that downloaded a file",
        "relevant": ["T1566.001", "INC-2026-003", "playbook-phishing"],
    },
    {
        "query": "malicious email attachment opened by an employee",
        "relevant": ["T1566.001", "playbook-phishing"],
    },
    {
        "query": "large upload to an unknown external host in the middle of the night",
        "relevant": [
            "T1048",
            "T1041",
            "data-exfiltration-response",
            "INC-2026-005",
            "playbook-data_exfiltration",
        ],
    },
    {
        "query": "stolen files sent out over the same connection used for command and control",
        "relevant": ["T1041"],
    },
    {
        "query": "malware checking in with its server over HTTPS at regular intervals",
        "relevant": ["T1071.001"],
    },
    {"query": "credential dumping from the lsass process", "relevant": ["T1003.001"]},
    {
        "query": "a new local or domain account appeared that nobody requested",
        "relevant": ["T1136", "playbook-credential_misuse"],
    },
    {
        "query": "program set to run every night through the task scheduler for persistence",
        "relevant": ["T1053.005"],
    },
    {
        "query": "files across the file share renamed and encrypted with a ransom note",
        "relevant": ["T1486", "ransomware-response"],
    },
    {
        "query": "should we isolate the host before collecting memory during ransomware",
        "relevant": ["ransomware-response", "T1486"],
    },
    {
        "query": "what evidence to collect after a brute force success",
        "relevant": ["brute-force-response", "playbook-brute_force", "T1110.001"],
    },
    {
        "query": "MFA stopped the attacker after a correct password was guessed",
        "relevant": ["INC-2026-002", "T1110.003"],
    },
    {
        "query": "VPN account compromised by password guessing",
        "relevant": ["INC-2026-001", "T1110.001", "brute-force-response"],
    },
    {
        "query": "admin credentials used at 3 am on a weekend from a new IP",
        "relevant": ["playbook-credential_misuse", "T1078"],
    },
    {
        "query": "office NAT makes many users look like one source of failed logins",
        "relevant": ["T1110.003", "T1110.001"],
    },
    {
        "query": "SFTP transfer of finance data to an outside server",
        "relevant": ["INC-2026-005", "T1048", "data-exfiltration-response"],
    },
    {"query": "T1110.003", "relevant": ["T1110.003", "password-spray-response", "INC-2026-002"]},
    {
        "query": "T1021.001 investigation steps",
        "relevant": ["lateral-movement-rdp-response", "T1021.001"],
    },
    {"query": "T1046 false positives", "relevant": ["T1046", "INC-2026-004", "port-scan-response"]},
    {
        "query": "when to escalate a password spray to incident response",
        "relevant": ["password-spray-response"],
    },
    {
        "query": "disable the compromised account but only with analyst approval",
        "relevant": [
            "brute-force-response",
            "password-spray-response",
            "lateral-movement-rdp-response",
            "playbook-brute_force",
            "playbook-credential_misuse",
        ],
    },
    {
        "query": "beaconing traffic to a suspicious domain after phishing",
        "relevant": ["T1071.001", "playbook-phishing"],
    },
]


def _ranked_docs(results: list[dict]) -> list[str]:
    seen: list[str] = []
    for r in results:
        doc_id = r["citation"]["doc_id"]
        if doc_id not in seen:
            seen.append(doc_id)
    return seen


def score_query(ranked: list[str], relevant: list[str]) -> dict[str, float]:
    relevant_set = set(relevant)
    first = next((i for i, d in enumerate(ranked, start=1) if d in relevant_set), None)
    return {
        "hit@1": float(bool(ranked[:1]) and ranked[0] in relevant_set),
        "hit@3": float(any(d in relevant_set for d in ranked[:3])),
        "recall@5": len(relevant_set & set(ranked[:5])) / len(relevant_set),
        "mrr": 1.0 / first if first else 0.0,
    }


def evaluate(kb: KnowledgeBase, queries: list[dict] | None = None) -> dict[str, Any]:
    queries = queries or EVAL_QUERIES
    known = {c.doc_id for c in kb.chunks.values()}
    for q in queries:
        missing = set(q["relevant"]) - known
        if missing:
            raise ValueError(f"Evaluation lists unknown documents: {sorted(missing)}")
    configs = [(mode, True) for mode in SEARCH_MODES] + [("hybrid", False)]
    report: dict[str, Any] = {"queries": len(queries), "embedder": kb.embedder.name, "configs": {}}
    for mode, rerank in configs:
        totals = {"hit@1": 0.0, "hit@3": 0.0, "recall@5": 0.0, "mrr": 0.0}
        misses = []
        for q in queries:
            # Ask for extra chunks so five distinct documents are usually available.
            results = kb.search(q["query"], limit=10, mode=mode, rerank=rerank)
            scores = score_query(_ranked_docs(results), q["relevant"])
            for key in totals:
                totals[key] += scores[key]
            if not scores["hit@3"]:
                misses.append(q["query"])
        name = mode if rerank else f"{mode} (no rerank)"
        report["configs"][name] = {
            **{k: round(v / len(queries), 3) for k, v in totals.items()},
            "missed_top3": misses,
        }
    return report


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Retrieval evaluation",
        "",
        f"Generated {datetime.now().strftime('%Y-%m-%d')} by "
        "`uv run --locked python -m sentinelx.rag evaluate`, with "
        f"{report['queries']} test queries and the `{report['embedder']}` embedder. "
        "Rerun the command to reproduce.",
        "",
        "| Search | hit@1 | hit@3 | recall@5 | MRR |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name, m in report["configs"].items():
        lines.append(f"| {name} | {m['hit@1']} | {m['hit@3']} | {m['recall@5']} | {m['mrr']} |")
    lines += ["", "## Queries with no relevant document in the top 3", ""]
    for name, m in report["configs"].items():
        missed = "; ".join(f'"{q}"' for q in m["missed_top3"]) or "none"
        lines.append(f"- **{name}:** {missed}")
    return "\n".join(lines) + "\n"
