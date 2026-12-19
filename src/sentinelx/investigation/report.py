"""Render an InvestigationResult as a Markdown report for people to read."""

from sentinelx.investigation.models import InvestigationResult


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(result: InvestigationResult) -> str:
    seeds = ", ".join(f"{s.type} `{s.value}`" for s in result.seed)
    lines = [
        f"# SentinelX investigation: {seeds}",
        "",
        f"**Verdict:** {result.verdict}  **Severity:** {result.severity} (score {result.score})",
        "",
        result.summary,
        "",
        "## Findings",
        "",
        "| Points | Finding | Confidence | ATT&CK | Evidence |",
        "|---:|---|---|---|---|",
    ]
    for f in sorted(result.findings, key=lambda f: -f.points):
        lines.append(
            f"| {f.points:+d} | **{_cell(f.title)}**: {_cell(f.detail)} | {f.confidence} | "
            f"{', '.join(f.techniques) or '-'} | {', '.join(f.evidence_ids) or '-'} |"
        )
    if not result.findings:
        lines.append("| 0 | No findings | - | - | - |")
    lines += ["", "## Timeline (UTC)", ""]
    for t in result.timeline:
        where = f" [{t.host}]" if t.host else ""
        tech = f" ({t.technique})" if t.technique else ""
        end = f" to {t.end}" if t.end else ""
        lines.append(f"- {t.timestamp}{end}{where} {_cell(t.description)}{tech}")
    if not result.timeline:
        lines.append("- No timestamped activity in scope.")
    lines += ["", "## MITRE ATT&CK", ""]
    for m in result.techniques:
        lines.append(f"- **{m.id}** {m.name} ({m.tactic}); evidence {', '.join(m.evidence_ids)}")
    if not result.techniques:
        lines.append("- None mapped.")
    lines += ["", "## Recommended actions (each needs a person's approval)", ""]
    for a in result.recommended_actions:
        lines.append(f"- `{a.action}` on `{a.target}`: {a.justification}")
    if not result.recommended_actions:
        lines.append("- None.")
    lines += [
        "",
        "## Evidence",
        "",
        "| ID | Source | Arguments | Result |",
        "|---|---|---|---|",
    ]
    for e in result.evidence:
        args = ", ".join(f"{k}={v}" for k, v in e.arguments.items()) or "-"
        lines.append(
            f"| {e.id} | {e.source_server}.{e.tool} | {_cell(args)} | {_cell(e.summary)} |"
        )
    lines += [
        "",
        "## References (retrieved knowledge, not evidence about this case)",
        "",
    ]
    for ref in result.references:
        where = ref.url or ref.path or ref.doc_id
        section = f", {ref.section}" if ref.section else ""
        lines.append(f"- **{_cell(ref.title)}**{_cell(section)} ({ref.source_type}; `{where}`)")
    if not result.references:
        lines.append("- None retrieved.")
    lines += ["", "## Limitations", ""] + [f"- {item}" for item in result.limitations]
    if result.incident_id:
        lines += ["", f"Incident case: **{result.incident_id}**"]
    return "\n".join(lines) + "\n"
