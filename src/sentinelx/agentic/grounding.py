"""Grounding checks: is every claim in a narrative backed by evidence?

A language model can write a fluent sentence that no evidence supports (a
"hallucination"). This module checks each sentence of a narrative:

  1. it must cite at least one evidence ID such as [E004] that really exists;
  2. every concrete value it mentions (IP address, domain, file hash, host,
     ATT&CK technique ID, large number) must appear in the evidence it cites,
     or, for a technique ID, in the assessment's technique map.

Sentences that fail are returned as unsupported claims. SentinelX then falls
back to its deterministic narrative and reports how many claims it rejected.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any

from sentinelx.investigation.iocs import DOMAIN, FILE_EXTENSIONS, HOST, IPV4, SHA256

CITATION = re.compile(r"\[(E\d{3}(?:\s*,\s*E\d{3})*)\]")
TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
NUMBER = re.compile(r"(?<![\w.])\d{2,}(?:,\d{3})*(?![\w.])")
SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z\[])")


@dataclass
class GroundingReport:
    sentences: int
    supported: int
    unsupported: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.sentences > 0 and not self.unsupported

    def to_dict(self) -> dict[str, Any]:
        return {
            "sentences": self.sentences,
            "supported": self.supported,
            "unsupported": self.unsupported,
        }


def _values(sentence: str) -> list[str]:
    text = CITATION.sub("", sentence)
    values = IPV4.findall(text) + [h.lower() for h in SHA256.findall(text)]
    values += [h for h in HOST.findall(text)]
    values += [
        d.lower()
        for d in DOMAIN.findall(text)
        if d.rsplit(".", 1)[-1].lower() not in FILE_EXTENSIONS and not IPV4.fullmatch(d)
    ]
    values += [n.replace(",", "") for n in NUMBER.findall(text)]
    return values


def check(
    narrative: str,
    evidence: list[dict[str, Any]],
    techniques: list[str] | None = None,
    findings: list[dict[str, Any]] | None = None,
) -> GroundingReport:
    """Check a narrative. Values may come from the cited evidence or from
    SentinelX's own findings computed from that evidence (e.g. "840 MB")."""
    by_id = {e["id"]: json.dumps(e, default=str).lower() for e in evidence}
    for f in findings or []:
        derived = (f["title"] + " " + f["detail"]).lower()
        for evidence_id in f["evidence_ids"]:
            if evidence_id in by_id:
                by_id[evidence_id] += " " + derived
    known_techniques = set(techniques or [])
    sentences = [s.strip() for s in SENTENCE.split(narrative.strip()) if s.strip()]
    report = GroundingReport(sentences=len(sentences), supported=0)
    for sentence in sentences:
        cited = [i.strip() for group in CITATION.findall(sentence) for i in group.split(",")]
        problems = []
        if not cited:
            problems.append("cites no evidence")
        missing = [i for i in cited if i not in by_id]
        if missing:
            problems.append(f"cites evidence that does not exist: {', '.join(missing)}")
        haystack = " ".join(by_id[i] for i in cited if i in by_id)
        for value in _values(sentence):
            if value.lower() not in haystack:
                problems.append(f"mentions {value!r}, which the cited evidence does not contain")
        for technique in TECHNIQUE.findall(CITATION.sub("", sentence)):
            if technique not in known_techniques:
                problems.append(f"names {technique}, which the assessment did not map")
        if problems:
            report.unsupported.append({"sentence": sentence, "problems": problems})
        else:
            report.supported += 1
    return report


# What the deterministic narrative says when there is nothing to report. It is
# a statement about the absence of findings, not a claim about the evidence, so
# the scorecard does not count it as an unsupported claim.
NO_FINDINGS = "No findings were made."


def deterministic_narrative(findings: list[dict[str, Any]], limit: int = 6) -> str:
    """One cited sentence per important finding: grounded by construction."""
    ranked = sorted(findings, key=lambda f: -abs(f["points"]))[:limit]
    sentences = []
    for f in ranked:
        cites = ", ".join(f["evidence_ids"][:4]) or "no evidence"
        # Keep each finding to one sentence so its citation covers all of it.
        detail = re.sub(r"\.\s+", "; ", f["detail"].strip()).rstrip(".")
        sentences.append(f"{f['title']}: {detail} [{cites}].")
    return " ".join(sentences) if sentences else NO_FINDINGS
