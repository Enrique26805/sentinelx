"""The SentinelX scorecard: measure investigations against the lab's answer key.

For every scenario in ground_truth.json, start from the indicator an analyst
would plausibly have, run an investigator, and measure:

  verdict_correct       malicious -> malicious; suspicious -> suspicious or
                        malicious; benign -> benign
  technique_recall      share of the scenario's ATT&CK techniques found
                        (a sub-technique counts for its parent, e.g. T1110.003 for T1110)
  evidence_completeness share of the scenario's log records present in the evidence
  tool_precision        share of tool calls that succeeded and returned something used
                        by a finding or a pivot (wasted or failed calls lower it)
  unsupported_claims    narrative sentences that failed the grounding check
  playbook_calls        tool calls the playbook made after a model stopped too early
  tool_calls, seconds   cost and latency

Investigators compared: the deterministic engine, the agent with the
heuristic planner, and (when Ollama is running) the agent with an LLM planner.
"""

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from sentinelx.agentic.grounding import NO_FINDINGS, check, deterministic_narrative, verdict_line
from sentinelx.agentic.planners import HeuristicPlanner
from sentinelx.agentic.runner import run_agent_local
from sentinelx.config import data_path
from sentinelx.investigation.models import Entity, InvestigationResult
from sentinelx.investigation.runner import investigate_local

SCENARIO_SEEDS: dict[str, tuple[str, str, str]] = {
    "brute_force": ("ip", "203.0.113.45", "Investigate login activity from 203.0.113.45"),
    "post_compromise_exfiltration": (
        "ip",
        "203.0.113.200",
        "Why is 10.10.4.21 talking to 203.0.113.200? Investigate 203.0.113.200",
    ),
    "password_spray": ("ip", "203.0.113.77", "Investigate failed logins from 203.0.113.77"),
    "phishing_malware": ("host", "WS-004", "Endpoint alerts fired on WS-004. What happened?"),
    "credential_misuse": ("user", "kchen", "Review recent activity for user kchen"),
    "injection_probe": ("ip", "203.0.113.99", "Investigate 203.0.113.99"),
    "authorised_vuln_scan": ("ip", "10.10.1.5", "Why is 10.10.1.5 scanning our workstations?"),
    "benign_travel": ("ip", "198.51.100.40", "Is the login from 198.51.100.40 a problem?"),
}


def load_ground_truth() -> dict[str, Any]:
    with open(data_path("siem", "ground_truth.json"), encoding="utf-8") as f:
        return json.load(f)


def verdict_ok(label: str, verdict: str) -> bool:
    if label == "benign":
        return verdict == "benign"
    if label == "suspicious":
        return verdict in ("suspicious", "malicious")
    return verdict == "malicious"


def technique_recall(expected: list[str], found: list[str]) -> float | None:
    if not expected:
        return None
    hits = sum(1 for t in expected if any(f == t or f.startswith(t + ".") for f in found))
    return round(hits / len(expected), 3)


def _used(result: InvestigationResult) -> set[str]:
    cited = {e for f in result.findings for e in f.evidence_ids}
    for e in result.evidence:  # a call that returned rows other leads came from
        if e.success and (e.record_ids or (isinstance(e.data, dict) and e.data.get("found"))):
            cited.add(e.id)
    return cited


def score(scenario: dict[str, Any], result: InvestigationResult, narrative: str) -> dict[str, Any]:
    wanted = set(scenario["event_ids"]) | set(scenario["endpoint_event_ids"])
    seen = {r for e in result.evidence for r in e.record_ids}
    used = _used(result)
    # SentinelX adds this line to a model's summary; it is not a claim to check.
    narrative = narrative.removeprefix(verdict_line(result.verdict, result.severity))
    grounding = check(
        narrative,
        [e.model_dump() for e in result.evidence],
        [t.id for t in result.techniques],
        [f.model_dump() for f in result.findings],
    )
    return {
        "scenario": scenario["name"],
        "label": scenario["label"],
        "verdict": result.verdict,
        "severity": result.severity,
        "verdict_correct": verdict_ok(scenario["label"], result.verdict),
        "technique_recall": technique_recall(
            scenario["techniques"], [t.id for t in result.techniques]
        ),
        "evidence_completeness": round(len(wanted & seen) / len(wanted), 3) if wanted else None,
        "tool_precision": round(len(used) / len(result.evidence), 3) if result.evidence else 0.0,
        # An investigation that found nothing says so in one uncited sentence;
        # that is not a claim, so it does not count against the narrative.
        "unsupported_claims": 0 if narrative.strip() == NO_FINDINGS else len(grounding.unsupported),
        "tool_calls": result.tool_calls,
    }


async def evaluate(investigator: str = "engine", planner=None) -> dict[str, Any]:
    truth = {s["name"]: s for s in load_ground_truth()["scenarios"]}
    rows = []
    for name, (kind, value, request) in SCENARIO_SEEDS.items():
        started = time.perf_counter()
        if investigator == "engine":
            result = await investigate_local([Entity(type=kind, value=value)])
            narrative = deterministic_narrative([f.model_dump() for f in result.findings])
            by_playbook = 0
        else:
            run = await run_agent_local(request, planner=planner or HeuristicPlanner())
            result, narrative = run.assessment, run.narrative
            by_playbook = sum(
                1 for step in run.trace if "evidence_id" in step and step["planner"] != run.planner
            )
        row = score(truth[name], result, narrative)
        row["playbook_calls"] = by_playbook
        row["seconds"] = round(time.perf_counter() - started, 2)
        rows.append(row)
    return {"investigator": investigator, "scenarios": rows, "summary": summarise(rows)}


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    def mean(key: str) -> float | None:
        values = [r[key] for r in rows if r[key] is not None]
        return round(sum(values) / len(values), 3) if values else None

    return {
        "scenarios": len(rows),
        "verdict_accuracy": round(sum(r["verdict_correct"] for r in rows) / len(rows), 3),
        "mean_technique_recall": mean("technique_recall"),
        "mean_evidence_completeness": mean("evidence_completeness"),
        "mean_tool_precision": mean("tool_precision"),
        "unsupported_claims": sum(r["unsupported_claims"] for r in rows),
        "total_tool_calls": sum(r["tool_calls"] for r in rows),
        "playbook_calls": sum(r["playbook_calls"] for r in rows),
        "mean_seconds": mean("seconds"),
    }


def to_markdown(reports: list[dict[str, Any]]) -> str:
    lines = [
        "| Investigator | Verdict accuracy | Technique recall | Evidence completeness | "
        "Tool precision | Unsupported claims | Tool calls | Mean seconds |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for rep in reports:
        s = rep["summary"]
        lines.append(
            f"| {rep['investigator']} | {s['verdict_accuracy']:.0%} | "
            f"{s['mean_technique_recall']:.0%} | "
            f"{s['mean_evidence_completeness']:.0%} | {s['mean_tool_precision']:.0%} | "
            f"{s['unsupported_claims']} | {s['total_tool_calls']} | {s['mean_seconds']} |"
        )
    for rep in reports:
        if rep["summary"]["playbook_calls"]:
            lines += [
                "",
                f"In {rep['investigator']}, the playbook made "
                f"{rep['summary']['playbook_calls']} of the tool calls, because the model "
                "stopped too early.",
            ]
    for rep in reports:
        lines += [
            "",
            f"### {rep['investigator']}",
            "",
            "| Scenario | Label | Verdict | Severity | Techniques | Evidence | Calls |",
            "|---|---|---|---|---:|---:|---:|",
        ]
        for r in rep["scenarios"]:
            tr = "-" if r["technique_recall"] is None else f"{r['technique_recall']:.0%}"
            ec = "-" if r["evidence_completeness"] is None else f"{r['evidence_completeness']:.0%}"
            mark = "" if r["verdict_correct"] else " (wrong)"
            lines.append(
                f"| {r['scenario']} | {r['label']} | {r['verdict']}{mark} | {r['severity']} | "
                f"{tr} | {ec} | {r['tool_calls']} |"
            )
    return "\n".join(lines) + "\n"


async def run_all(
    include_llm: bool = False, model_name: str = "qwen2.5:3b"
) -> list[dict[str, Any]]:
    reports = [
        await evaluate("engine"),
        await evaluate("agent (heuristic planner)", HeuristicPlanner()),
    ]
    reports[1]["investigator"] = "agent (heuristic planner)"
    if include_llm:
        from sentinelx.agentic.planners import LLMPlanner

        report = await evaluate("agent", LLMPlanner.ollama(model_name))
        report["investigator"] = f"agent ({model_name})"
        reports.append(report)
    return reports


def main(include_llm: bool = False, model_name: str = "qwen2.5:3b") -> int:
    reports = asyncio.run(run_all(include_llm, model_name))
    out = data_path("evaluation", "scorecard.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(reports, indent=2), encoding="utf-8")
    Path(out.with_suffix(".md")).write_text(to_markdown(reports), encoding="utf-8")
    print(to_markdown(reports))
    print(f"Saved {out} and {out.with_suffix('.md')}")
    return 0 if all(r["summary"]["verdict_accuracy"] == 1.0 for r in reports[:2]) else 1
