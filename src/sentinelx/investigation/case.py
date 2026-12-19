"""Turn an investigation result into an incident case on the IR server.

Writes go through the same tool-calling function as everything else, so
they are policy-checked and audited. Response actions become approval
requests: recorded for a person, never executed.
"""

from typing import Any

from sentinelx.investigation.engine import ToolCaller
from sentinelx.investigation.models import InvestigationResult

CASE_WORTHY = {"malicious", "suspicious"}


async def open_case(result: InvestigationResult, call: ToolCaller) -> dict[str, Any]:
    if result.verdict not in CASE_WORTHY:
        return {"opened": False, "reason": f"Verdict is {result.verdict}; no incident opened."}
    indicators = sorted({e.value for e in result.entities if e.type in ("ip", "domain", "sha256")})[
        :50
    ]
    seed = ", ".join(s.value for s in result.seed)
    created = await call(
        "create_incident",
        {
            "title": f"{result.verdict.capitalize()} activity involving {seed}"[:200],
            "summary": result.summary[:4000],
            "severity": result.severity,
            "indicators": indicators,
        },
    )
    if not created.get("success"):
        return {"opened": False, "reason": created.get("error")}
    incident_id = created["result"]["id"]
    await call(
        "assign_severity",
        {
            "incident_id": incident_id,
            "severity": result.severity,
            "rationale": f"Score {result.score}: " + "; ".join(result.severity_rationale[:6]),
        },
    )
    evidence_by_id = {e.id: e for e in result.evidence}
    for finding in result.findings:
        source = evidence_by_id.get(finding.evidence_ids[0]) if finding.evidence_ids else None
        await call(
            "add_evidence",
            {
                "incident_id": incident_id,
                "source_server": source.source_server if source else "sentinelx-investigation",
                "tool": source.tool if source else "analysis",
                "summary": f"{finding.title}: {finding.detail}"[:4000],
                "reference": ",".join(finding.record_ids[:20]) or None,
                "observed_at": finding.first_seen,
                "confidence": finding.confidence,
            },
        )
    approvals = []
    for action in result.recommended_actions:
        response = await call(
            "request_response_approval",
            {
                "incident_id": incident_id,
                "action": action.action,
                "target": action.target,
                "justification": action.justification,
            },
        )
        if response.get("success"):
            approvals.append(response["result"]["id"])
    return {"opened": True, "incident_id": incident_id, "approval_requests": approvals}
