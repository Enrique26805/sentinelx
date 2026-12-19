"""Run investigations from the API and store what they find.

An investigation runs in the background after the API has answered
`202 Accepted`. While it runs, every step and every piece of evidence is
committed straight away, so the dashboard can follow along live through the
Server-Sent Events endpoint.

Two *runners* exist, and both are swappable (tests inject fakes):
  playbook - a fixed list of read-only tools; deterministic, no AI model
  agent    - the local LangGraph agent picks tools; needs Ollama
"""

import os
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from sentinelx.backend import schemas
from sentinelx.backend.db import utcnow
from sentinelx.backend.mcp_bridge import ToolBox, ToolOutcome, open_toolbox
from sentinelx.backend.models import (
    Evidence,
    Incident,
    IncidentNote,
    Investigation,
    InvestigationStep,
)
from sentinelx.backend.services import NotFoundError

MAX_FOLLOW_UP_USERS = 10
SYNTHETIC_LIMITATION = "All SentinelX data is synthetic; nothing was checked on real systems."

# Which kind of trust each tool's output deserves (see models.CONFIDENCE_CLASSES).
EXTERNAL_TOOLS = frozenset(
    {
        "lookup_ip_reputation",
        "check_domain_reputation",
        "lookup_file_hash",
        "check_known_exploited_vulnerability",
    }
)
DERIVED_TOOLS = frozenset(
    {
        "count_events",
        "correlate_ip_activity",
        "get_network_activity_by_ip",
        "identify_unusual_ports",
        "summarise_network_flows",
        "detect_beaconing",
        "detect_port_scan",
    }
)


@dataclass(frozen=True)
class InvestigationSpec:
    id: int
    mode: str
    request: str
    target_ip: str | None
    target_user: str | None


@dataclass
class EvidenceItem:
    source_server: str
    tool: str
    entity: str | None
    confidence: str
    summary: str
    observed_at: datetime | None = None
    references: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    raw: Any = None
    limitations: str = ""


class Recorder(Protocol):
    def status(self, message: str) -> None: ...
    def tool_call(self, outcome: ToolOutcome) -> None: ...


Runner = Callable[[InvestigationSpec, Recorder], Awaitable[dict[str, Any]]]
ToolBoxFactory = Callable[[], Any]


# --- Turning tool results into evidence -------------------------------------


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def _events(result: Any) -> list[dict[str, Any]]:
    events = result.get("events") if isinstance(result, dict) else None
    return [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []


def evidence_from_outcome(outcome: ToolOutcome) -> EvidenceItem | None:
    """Describe one successful tool result as evidence with provenance."""
    if not outcome.success or outcome.server is None:
        return None
    result = outcome.result
    args = outcome.arguments
    entity = next(
        (
            str(args[key])
            for key in ("ip", "username", "hostname", "domain", "sha256")
            if args.get(key)
        ),
        None,
    )
    if outcome.tool in EXTERNAL_TOOLS:
        confidence = "external"
    elif outcome.tool in DERIVED_TOOLS:
        confidence = "derived"
    else:
        confidence = "observed"

    data: dict[str, Any] = {}
    references: list[str] = []
    observed_at = None
    limitations = ""
    events = _events(result)

    if events:
        outcomes: dict[str, int] = {}
        for event in events:
            key = str(event.get("outcome", "other"))
            outcomes[key] = outcomes.get(key, 0) + 1
        users = sorted({e["user"] for e in events if isinstance(e.get("user"), str)})
        times = sorted(t for t in (_parse_time(e.get("timestamp")) for e in events) if t)
        references = [str(e["event_id"]) for e in events if e.get("event_id")]
        observed_at = times[0] if times else None
        data = {
            "event_count": len(events),
            "outcomes": outcomes,
            "users": users,
            "first_seen": times[0].isoformat() if times else None,
            "last_seen": times[-1].isoformat() if times else None,
        }
        counts = ", ".join(f"{n} {k}" for k, n in sorted(outcomes.items()))
        summary = f"{len(events)} event(s) for {entity or 'the query'} ({counts})"
        if isinstance(result, dict) and result.get("truncated"):
            limitations = "The tool returned a truncated list of events."
    elif outcome.tool == "lookup_ip_reputation" and isinstance(result, dict):
        data = {k: result.get(k) for k in ("label", "confidence", "reason", "tags", "found")}
        summary = f"Reputation of {entity}: {result.get('label', 'unknown')}"
        if result.get("label") in (None, "unknown"):
            limitations = (
                "Unknown means the IP is absent from the sample data, not that it is safe."
            )
    elif outcome.tool == "get_network_activity_by_ip" and isinstance(result, dict):
        activity = result.get("activity") if isinstance(result.get("activity"), dict) else {}
        data = {
            k: activity.get(k)
            for k in (
                "connection_count",
                "destination_host",
                "destination_port",
                "protocol",
                "first_seen",
                "last_seen",
            )
        }
        observed_at = _parse_time(activity.get("first_seen"))
        summary = (
            f"{activity.get('connection_count', 0)} network connection(s) from {entity}"
            if activity
            else f"No network activity found for {entity}"
        )
    elif outcome.tool == "lookup_user_endpoint" and isinstance(result, dict):
        endpoint = result.get("endpoint") if isinstance(result.get("endpoint"), dict) else {}
        data = {
            "found": result.get("found"),
            "role": result.get("role"),
            "hostname": endpoint.get("hostname"),
            "endpoint_ip": endpoint.get("ip"),
        }
        summary = (
            f"{entity} uses {endpoint.get('hostname')} ({endpoint.get('ip')})"
            if result.get("found")
            else f"No endpoint inventory record for {entity}"
        )
    else:
        summary = f"Result of {outcome.tool}" + (f" for {entity}" if entity else "")

    if isinstance(result, dict) and result.get("simulated"):
        limitations = (limitations + " Simulated data.").strip()
    return EvidenceItem(
        source_server=outcome.server,
        tool=outcome.tool,
        entity=entity,
        confidence=confidence,
        summary=summary,
        observed_at=observed_at,
        references=references,
        data=data,
        raw=result,
        limitations=limitations,
    )


def build_report(outcomes: Iterable[ToolOutcome], targets: str) -> dict[str, Any]:
    """Write the report from verified tool results only (no model involved)."""
    from sentinelx.agent import (
        build_evidence_facts,
        build_evidence_hypotheses,
        build_recommended_actions,
    )

    outcomes = list(outcomes)
    evidence = [
        {
            "tool": o.tool,
            "server": o.server,
            "success": o.success,
            "result": o.result,
            "arguments": o.arguments,
        }
        for o in outcomes
    ]
    failed = [o for o in outcomes if not o.success]
    sources = sorted({o.server for o in outcomes if o.success and o.server})
    limitations = [f"{o.tool} failed: {o.error}" for o in failed]
    limitations.append(SYNTHETIC_LIMITATION)
    return {
        "summary": (
            f"Collected {len(outcomes) - len(failed)} result(s) from {len(sources)} source(s) "
            f"about {targets}."
        ),
        "facts": build_evidence_facts(evidence),
        "hypotheses": build_evidence_hypotheses(evidence),
        "recommended_actions": build_recommended_actions(evidence),
        "limitations": limitations,
        "pending_actions": [],
    }


# --- Runners ----------------------------------------------------------------


def _targets(spec: InvestigationSpec) -> str:
    parts = [p for p in (spec.target_ip, spec.target_user) if p]
    return " and ".join(parts) or "the request"


async def run_playbook(
    spec: InvestigationSpec,
    recorder: Recorder,
    toolbox_factory: ToolBoxFactory = open_toolbox,
) -> dict[str, Any]:
    """Deterministic investigation: always the same read-only tools, in order."""
    plan: list[tuple[str, dict[str, Any]]] = []
    if spec.target_ip:
        plan += [
            ("get_events_by_ip", {"ip": spec.target_ip}),
            ("lookup_ip_reputation", {"ip": spec.target_ip}),
            ("get_network_activity_by_ip", {"ip": spec.target_ip}),
        ]
    if spec.target_user:
        plan += [
            ("get_events_by_user", {"username": spec.target_user}),
            ("lookup_user_endpoint", {"username": spec.target_user}),
        ]

    outcomes: list[ToolOutcome] = []
    recorder.status("Connecting to the MCP servers.")
    async with toolbox_factory() as box:
        recorder.status(f"Running {len(plan)} playbook step(s) for {_targets(spec)}.")
        for tool, arguments in plan:
            outcome = await box.call(tool, arguments)
            recorder.tool_call(outcome)
            outcomes.append(outcome)

        # Follow the evidence: look up the computer of every user the IP touched.
        seen_users = sorted(
            {
                user
                for o in outcomes
                if o.tool == "get_events_by_ip" and o.success
                for user in {e.get("user") for e in _events(o.result)}
                if isinstance(user, str) and user and user != spec.target_user
            }
        )
        if len(seen_users) > MAX_FOLLOW_UP_USERS:
            recorder.status(
                f"{len(seen_users)} users found; looking up the first {MAX_FOLLOW_UP_USERS}."
            )
        for user in seen_users[:MAX_FOLLOW_UP_USERS]:
            outcome = await box.call("lookup_user_endpoint", {"username": user})
            recorder.tool_call(outcome)
            outcomes.append(outcome)

    return build_report(outcomes, _targets(spec))


async def run_agent(
    spec: InvestigationSpec,
    recorder: Recorder,
    toolbox_factory: ToolBoxFactory = open_toolbox,
) -> dict[str, Any]:
    """Let the local LangGraph agent choose tools, within the host's limits."""
    from sentinelx.agent import run_investigation

    request = spec.request.strip()
    if spec.target_ip and spec.target_ip not in request:
        request = f"{request}\nInvestigate IP address {spec.target_ip}.".strip()
    if spec.target_user and spec.target_user not in request:
        request = f"{request}\nInvestigate user account {spec.target_user}.".strip()

    model_name = os.environ.get("SENTINELX_OLLAMA_MODEL", "qwen2.5:3b")
    recorder.status("Connecting to the MCP servers.")
    async with toolbox_factory() as box:
        recorder.status(f"Asking the local model {model_name} to plan the investigation.")

        async def execute(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            outcome = await box.call(tool, arguments if isinstance(arguments, dict) else {})
            recorder.tool_call(outcome)
            return {
                "tool": tool,
                "server": outcome.server,
                "arguments": arguments,
                "success": outcome.success,
                **({"result": outcome.result} if outcome.success else {"error": outcome.error}),
            }

        try:
            state = await run_investigation(
                request, box.available_tools(), execute, model_name=model_name
            )
        except ConnectionError as error:
            raise RuntimeError(
                f"Could not reach Ollama ({error}). Start Ollama and run "
                f"'ollama pull {model_name}', or use playbook mode."
            ) from error

    report = dict(state.get("report") or {})
    report.setdefault("summary", "The agent finished without a summary.")
    report.setdefault("facts", [])
    report.setdefault("hypotheses", [])
    report.setdefault("recommended_actions", [])
    report["limitations"] = [
        "Tool choices were made by a local language model; review the evidence.",
        SYNTHETIC_LIMITATION,
    ]
    report["pending_actions"] = list(state.get("pending_actions") or [])
    return report


DEFAULT_RUNNERS: dict[str, Runner] = {"playbook": run_playbook, "agent": run_agent}


# --- Recording progress -----------------------------------------------------


class DatabaseRecorder:
    """Write each step and piece of evidence in its own short transaction.

    Committing immediately is what makes progress visible to other requests
    (the live stream) while the investigation is still running.
    """

    def __init__(self, session_factory: sessionmaker[Session], investigation_id: int) -> None:
        self._factory = session_factory
        self._id = investigation_id

    def _next_seq(self, session: Session) -> int:
        current = session.scalar(
            select(func.max(InvestigationStep.seq)).where(
                InvestigationStep.investigation_id == self._id
            )
        )
        return (current or 0) + 1

    def _add_step(self, **fields: Any) -> None:
        with self._factory() as session:
            session.add(
                InvestigationStep(investigation_id=self._id, seq=self._next_seq(session), **fields)
            )
            session.commit()

    def status(self, message: str) -> None:
        self._add_step(kind="status", message=message)

    def error(self, message: str) -> None:
        self._add_step(kind="error", message=message)

    def tool_call(self, outcome: ToolOutcome) -> None:
        if outcome.denied:
            kind, message = "denied", f"Blocked {outcome.tool}: {outcome.error}"
        elif outcome.success:
            kind, message = "tool_call", f"Called {outcome.tool}"
        else:
            kind, message = "tool_call", f"{outcome.tool} failed: {outcome.error}"
        self._add_step(
            kind=kind,
            message=message,
            server=outcome.server,
            tool=outcome.tool,
            arguments=outcome.arguments,
            success=outcome.success,
            duration_ms=outcome.duration_ms,
        )
        item = evidence_from_outcome(outcome)
        if item is None:
            return
        with self._factory() as session:
            session.add(
                Evidence(
                    investigation_id=self._id,
                    source_server=item.source_server,
                    tool=item.tool,
                    entity=item.entity,
                    confidence=item.confidence,
                    summary=item.summary,
                    observed_at=item.observed_at,
                    references=item.references,
                    data=item.data,
                    raw=item.raw,
                    limitations=item.limitations,
                )
            )
            session.commit()


# --- Service functions used by the API --------------------------------------


def create_investigation(session: Session, data: schemas.InvestigationCreate) -> Investigation:
    if data.incident_id is not None and session.get(Incident, data.incident_id) is None:
        raise NotFoundError(f"Incident {data.incident_id} not found.")
    investigation = Investigation(
        incident_id=data.incident_id,
        mode=data.mode,
        status="queued",
        request=data.request.strip(),
        target_ip=str(data.target_ip) if data.target_ip is not None else None,
        target_user=data.target_user,
    )
    session.add(investigation)
    if data.incident_id is not None:
        session.flush()  # assigns investigation.id
        session.add(
            IncidentNote(
                incident_id=data.incident_id,
                kind="investigation",
                message=f"Investigation {investigation.id} started ({data.mode} mode).",
                data={"investigation_id": investigation.id},
            )
        )
    session.commit()
    return investigation


def get_investigation(session: Session, investigation_id: int) -> Investigation:
    investigation = session.get(Investigation, investigation_id)
    if investigation is None:
        raise NotFoundError(f"Investigation {investigation_id} not found.")
    return investigation


def list_investigations(
    session: Session,
    *,
    status: str | None = None,
    incident_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Investigation], int]:
    query = select(Investigation)
    if status is not None:
        query = query.where(Investigation.status == status)
    if incident_id is not None:
        query = query.where(Investigation.incident_id == incident_id)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(
        query.order_by(Investigation.id.desc()).limit(limit).offset(offset)
    ).all()
    return list(rows), total


async def execute_investigation(
    session_factory: sessionmaker[Session],
    runners: dict[str, Runner],
    investigation_id: int,
) -> None:
    """Run one queued investigation to the end and record how it finished."""
    with session_factory() as session:
        investigation = session.get(Investigation, investigation_id)
        if investigation is None or investigation.status != "queued":
            return
        investigation.status = "running"
        investigation.started_at = utcnow()
        session.commit()
        spec = InvestigationSpec(
            id=investigation.id,
            mode=investigation.mode,
            request=investigation.request,
            target_ip=investigation.target_ip,
            target_user=investigation.target_user,
        )

    recorder = DatabaseRecorder(session_factory, investigation_id)
    report: dict[str, Any] | None = None
    error: str | None = None
    try:
        raw_report = await runners[spec.mode](spec, recorder)
        report = schemas.InvestigationReport.model_validate(raw_report).model_dump()
        recorder.status("Investigation finished.")
    except Exception as exc:  # record any failure instead of losing it in a log
        error = f"{type(exc).__name__}: {exc}"
        recorder.error(f"Investigation failed: {error}")

    with session_factory() as session:
        investigation = session.get(Investigation, investigation_id)
        investigation.status = "failed" if error else "completed"
        investigation.report = report
        investigation.error = error
        investigation.finished_at = utcnow()
        session.commit()


def mark_interrupted(session_factory: sessionmaker[Session]) -> int:
    """Fail investigations left queued or running by a previous API process."""
    with session_factory() as session:
        try:
            stuck = session.scalars(
                select(Investigation).where(Investigation.status.in_(("queued", "running")))
            ).all()
        except Exception:  # tables not created yet: nothing to clean up
            return 0
        for investigation in stuck:
            investigation.status = "failed"
            investigation.error = "Interrupted: the API stopped before it finished."
            investigation.finished_at = utcnow()
        session.commit()
        return len(stuck)


def iter_new_activity(
    session: Session, investigation_id: int, after_step: int, after_evidence: int
) -> tuple[list[InvestigationStep], list[Evidence], Investigation]:
    """Steps and evidence added since the client last looked (for live streaming)."""
    investigation = get_investigation(session, investigation_id)
    steps = session.scalars(
        select(InvestigationStep)
        .where(
            InvestigationStep.investigation_id == investigation_id,
            InvestigationStep.seq > after_step,
        )
        .order_by(InvestigationStep.seq)
    ).all()
    evidence = session.scalars(
        select(Evidence)
        .where(Evidence.investigation_id == investigation_id, Evidence.id > after_evidence)
        .order_by(Evidence.id)
    ).all()
    return list(steps), list(evidence), investigation


__all__ = [
    "DEFAULT_RUNNERS",
    "DatabaseRecorder",
    "EvidenceItem",
    "InvestigationSpec",
    "Runner",
    "ToolBox",
    "build_report",
    "create_investigation",
    "evidence_from_outcome",
    "execute_investigation",
    "get_investigation",
    "iter_new_activity",
    "list_investigations",
    "mark_interrupted",
    "run_agent",
    "run_playbook",
]
