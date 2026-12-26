"""Run investigations from the API and store what they find.

An investigation runs in the background after the API has answered
`202 Accepted`. While it runs, every step and every piece of evidence is
committed straight away, so the dashboard can follow along live through the
Server-Sent Events endpoint.

Two *runners* exist, and both are swappable (tests inject fakes):
  engine - SentinelX's deterministic investigation engine
           (src/sentinelx/investigation): it pivots across all five MCP
           servers, scores severity with reasons, maps ATT&CK techniques and
           builds the attack timeline. No AI model involved.
  agent  - the LangGraph agent: a planner (rule-based, or a local model via
           Ollama) picks read-only tools step by step, then the engine's
           scoring assesses what it found.

The backend does not re-implement investigation logic: it calls the engine
and stores its result. Tool permissions come from sentinelx.mcp_client's
policy (the engine uses the "workflow" role, the AI agent the "agent" role).
"""

import logging
import os
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from opentelemetry import context as otel_context
from opentelemetry import trace
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from sentinelx import telemetry
from sentinelx.backend import schemas
from sentinelx.backend.db import exclusive, utcnow
from sentinelx.backend.models import (
    Evidence,
    Incident,
    IncidentNote,
    Investigation,
    InvestigationStep,
)
from sentinelx.backend.services import NotFoundError
from sentinelx.investigation import Entity, InvestigationResult, extract

logger = logging.getLogger(__name__)

# Any fixed number works, as long as nothing else uses it for its own lock.
START_LOCK_ID = 7_301_001

INTERNAL_ERROR = "The investigation failed because of an internal error."

SYNTHETIC_LIMITATION = "All SentinelX data is synthetic; nothing was checked on real systems."

# Which kind of trust each tool's raw output deserves (see models.CONFIDENCE_CLASSES).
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
        "get_detection_alerts",
    }
)
ENTITY_ARGUMENTS = ("ip", "source_ip", "username", "hostname", "domain", "sha256", "cve_id")


class InvestigationError(Exception):
    """A failure whose message is written for the analyst and safe to show.

    Any other exception may name files, addresses or library internals, so its
    text goes to the server log only.
    """


class LimitReachedError(Exception):
    """Raised when the maximum number of investigations is already active."""


@dataclass(frozen=True)
class InvestigationSpec:
    id: int
    mode: str
    request: str
    target_ip: str | None
    target_user: str | None
    open_case: bool = False
    planner: str = "heuristic"


@dataclass
class EvidenceItem:
    """One tool result described as evidence, with provenance."""

    source_server: str
    tool: str
    entity: str | None
    confidence: str
    summary: str
    arguments: dict[str, Any] = field(default_factory=dict)
    success: bool = True
    engine_id: str | None = None
    observed_at: datetime | None = None
    references: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    raw: Any = None
    limitations: str = ""
    error: str | None = None
    duration_ms: int | None = None


class Recorder(Protocol):
    def status(self, message: str) -> None: ...
    def tool_result(self, item: EvidenceItem) -> None: ...
    def complete_evidence(self, items: list[EvidenceItem]) -> None: ...


Runner = Callable[[InvestigationSpec, Recorder], Awaitable[dict[str, Any]]]
ToolCaller = Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]]
# Same shape as sentinelx.investigation.investigate_live.
Investigate = Callable[..., Awaitable[InvestigationResult]]


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def confidence_for(tool: str) -> str:
    if tool in EXTERNAL_TOOLS:
        return "external"
    if tool in DERIVED_TOOLS:
        return "derived"
    return "observed"


def entity_for(arguments: dict[str, Any]) -> str | None:
    return next((str(arguments[k]) for k in ENTITY_ARGUMENTS if arguments.get(k)), None)


def seeds_for(spec: InvestigationSpec) -> list[Entity]:
    """Indicators to start from: the explicit targets plus any found in the request."""
    seeds: list[Entity] = []
    if spec.target_ip:
        seeds.append(Entity(type="ip", value=spec.target_ip))
    if spec.target_user:
        seeds.append(Entity(type="user", value=spec.target_user))
    for entity in extract(spec.request) if spec.request else []:
        if entity.key() not in {s.key() for s in seeds}:
            seeds.append(entity)
    return seeds


def evidence_from_engine(evidence: Any) -> EvidenceItem:
    """Convert the engine's Evidence model into our stored evidence shape."""
    data = evidence.data if isinstance(evidence.data, dict) else {}
    limitations = []
    if data.get("simulated"):
        limitations.append("Simulated data.")
    if data.get("truncated"):
        limitations.append("The tool returned a truncated list.")
    if evidence.tool == "lookup_ip_reputation" and data.get("label") in (None, "unknown"):
        limitations.append("Unknown means absent from the sample data, not safe.")
    return EvidenceItem(
        source_server=evidence.source_server,
        tool=evidence.tool,
        entity=entity_for(evidence.arguments),
        confidence=confidence_for(evidence.tool),
        summary=evidence.summary,
        arguments=evidence.arguments,
        success=evidence.success,
        engine_id=evidence.id,
        observed_at=_parse_time(evidence.observed_from),
        references=list(evidence.record_ids),
        data={
            "engine_evidence_id": evidence.id,
            "observed_from": evidence.observed_from,
            "observed_to": evidence.observed_to,
            "arguments": evidence.arguments,
        },
        raw=evidence.data,
        limitations=" ".join(limitations),
        error=evidence.error,
        duration_ms=int(evidence.duration_ms),
    )


def report_from_result(result: InvestigationResult) -> dict[str, Any]:
    """Keep the engine's full result, plus plain-text lists for simple clients."""
    facts = [
        f"{f.title}: {f.detail}"
        for f in result.findings
        if f.confidence in ("observed", "derived", "external")
    ]
    hypotheses = [f"{f.title}: {f.detail}" for f in result.findings if f.confidence == "hypothesis"]
    return {
        "summary": result.summary,
        "facts": facts,
        "hypotheses": hypotheses,
        "recommended_actions": [
            f"{a.action} {a.target}: {a.justification}" for a in result.recommended_actions
        ],
        "limitations": [*result.limitations, SYNTHETIC_LIMITATION],
        "pending_actions": [],
        "verdict": result.verdict,
        "severity": result.severity,
        "score": result.score,
        "severity_rationale": result.severity_rationale,
        "entities": [e.model_dump() for e in result.entities],
        "findings": [f.model_dump() for f in result.findings],
        "techniques": [t.model_dump() for t in result.techniques],
        "timeline": [t.model_dump() for t in result.timeline],
        "proposed_actions": [a.model_dump() for a in result.recommended_actions],
        "unavailable_servers": result.unavailable_servers,
        "case_ref": result.incident_id,
        "tool_calls": result.tool_calls,
    }


# --- Connections to the MCP servers ----------------------------------------
#
# Runners get their tools from a context manager, so tests can swap the live
# MCP servers (subprocesses over stdio) for in-process functions.


@dataclass
class EngineTools:
    investigate: Investigate  # same contract as investigate_live
    call: ToolCaller  # workflow-role tool calls, used for knowledge lookups


@dataclass
class AgentTools:
    run_agent: Callable[..., Awaitable[Any]]  # same contract as run_agent_live
    call: ToolCaller  # workflow-role tool calls, used to file cases and look up knowledge


@asynccontextmanager
async def live_engine_tools() -> AsyncIterator[EngineTools]:
    from sentinelx.investigation import investigate_live
    from sentinelx.mcp_client import MCPConnectionManager

    async with MCPConnectionManager() as manager:

        async def investigate(seeds, **kwargs):
            return await investigate_live(seeds, manager=manager, **kwargs)

        async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            return (await manager.call(tool, arguments, "workflow")).to_dict()

        yield EngineTools(investigate, call)


@asynccontextmanager
async def live_agent_tools() -> AsyncIterator[AgentTools]:
    from sentinelx.agentic.runner import run_agent_live
    from sentinelx.mcp_client import MCPConnectionManager

    async with MCPConnectionManager() as manager:

        async def run_agent(request: str, **kwargs):
            return await run_agent_live(request, manager=manager, **kwargs)

        async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            return (await manager.call(tool, arguments, "workflow")).to_dict()

        yield AgentTools(run_agent, call)


async def related_knowledge(
    result: InvestigationResult, call: ToolCaller, max_techniques: int = 5
) -> tuple[list[dict[str, Any]], list[str]]:
    """Look up reference material for each ATT&CK technique the evidence matched.

    Retrieved knowledge is kept apart from evidence: it explains what a
    technique is and how to respond, it does not prove anything happened.
    """
    passages: list[dict[str, Any]] = []
    seen: set[str] = set()
    for technique in result.techniques[:max_techniques]:
        outcome = await call(
            "search_knowledge",
            {"query": f"{technique.id} {technique.name}", "technique": technique.id, "limit": 2},
        )
        if not outcome.get("success"):
            return passages, [f"Knowledge base lookup failed: {outcome.get('error')}"]
        for passage in (outcome.get("result") or {}).get("results", []):
            chunk_id = passage.get("citation", {}).get("chunk_id")
            if chunk_id and chunk_id not in seen:
                seen.add(chunk_id)
                passages.append({**passage, "for_technique": technique.id})
    return passages, []


# --- Runners ----------------------------------------------------------------


async def run_engine(
    spec: InvestigationSpec,
    recorder: Recorder,
    tools: Callable[[], Any] = live_engine_tools,
) -> dict[str, Any]:
    """Run the deterministic engine over the MCP servers and record progress."""
    seeds = seeds_for(spec)
    if not seeds:
        raise InvestigationError(
            "No indicator (IP, user, host, domain, hash or CVE) to investigate."
        )
    pending_arguments: dict[str, dict[str, Any]] = {}

    async def progress(kind: str, payload: dict[str, Any]) -> None:
        if kind == "started":
            names = ", ".join(f"{s['type']} {s['value']}" for s in payload.get("seeds", []))
            recorder.status(f"Started from {names}.")
        elif kind == "phase":
            recorder.status(f"Phase: {payload.get('name')}.")
        elif kind == "pivot":
            entity = payload.get("entity", {})
            recorder.status(f"Following {entity.get('type')} {entity.get('value')}.")
        elif kind == "tool_started":
            pending_arguments[payload.get("tool", "")] = payload.get("arguments") or {}
        elif kind == "evidence":
            tool = payload.get("tool", "")
            recorder.tool_result(_live_item(payload, pending_arguments.pop(tool, {})))
        elif kind == "concluded":
            recorder.status(
                f"Verdict {payload.get('verdict')}, severity {payload.get('severity')} "
                f"(score {payload.get('score')})."
            )

    recorder.status("Connecting to the MCP servers.")
    async with tools() as connected:
        result = await connected.investigate(seeds, create_case=spec.open_case, progress=progress)
        recorder.status("Looking up reference material for the matched techniques.")
        knowledge, knowledge_limits = await related_knowledge(result, connected.call)
    # The live events carry summaries only; now store full provenance and raw data.
    recorder.complete_evidence([evidence_from_engine(e) for e in result.evidence])
    if result.incident_id:
        recorder.status(f"Opened case {result.incident_id} in the incident response store.")
    report = report_from_result(result)
    report["knowledge"] = knowledge
    report["limitations"] = [*knowledge_limits, *report["limitations"]]
    return report


def _live_item(payload: dict[str, Any], arguments: dict[str, Any]) -> EvidenceItem:
    tool = payload.get("tool", "")
    return EvidenceItem(
        source_server=payload.get("server") or "unknown",
        tool=tool,
        entity=entity_for(arguments),
        confidence=confidence_for(tool),
        summary=payload.get("summary") or "",
        arguments=arguments,
        success=bool(payload.get("success")),
        engine_id=payload.get("id"),
    )


async def run_agent(
    spec: InvestigationSpec,
    recorder: Recorder,
    tools: Callable[[], Any] = live_agent_tools,
) -> dict[str, Any]:
    """Run the LangGraph agent (read-only "agent" role) and record its steps.

    The agent's planner picks each tool: `heuristic` is rule-based and needs
    nothing installed; `ollama` asks a local language model. Proposed response
    actions come back as pending decisions; with open_case they are filed as
    approval requests for a person to decide in the API.
    """
    from sentinelx.agentic import HeuristicPlanner, LLMPlanner
    from sentinelx.investigation.case import open_case

    request = spec.request.strip()
    if spec.target_ip and spec.target_ip not in request:
        request = f"{request}\nInvestigate IP address {spec.target_ip}.".strip()
    if spec.target_user and spec.target_user not in request:
        request = f"{request}\nInvestigate user account {spec.target_user}.".strip()

    model_name = os.environ.get("SENTINELX_OLLAMA_MODEL", "qwen2.5:3b")
    planner = LLMPlanner.ollama(model_name) if spec.planner == "ollama" else HeuristicPlanner()
    pending_arguments: dict[str, dict[str, Any]] = {}

    async def progress(kind: str, payload: dict[str, Any]) -> None:
        if kind == "started":
            names = ", ".join(f"{s['type']} {s['value']}" for s in payload.get("seeds", []))
            recorder.status(f"Agent started ({payload.get('planner')} planner) from {names}.")
        elif kind == "decision":
            if payload.get("tool"):
                pending_arguments[payload["tool"]] = payload.get("arguments") or {}
            if payload.get("outcome") not in (None, "accepted"):
                recorder.status(
                    f"Planner step {payload.get('step')}: {payload.get('tool') or 'finish'} "
                    f"({payload.get('outcome')}). {payload.get('rationale') or ''}".strip()
                )
        elif kind == "evidence":
            tool = payload.get("tool", "")
            recorder.tool_result(_live_item(payload, pending_arguments.pop(tool, {})))
        elif kind == "assessed":
            recorder.status(
                f"Assessment: verdict {payload.get('verdict')}, severity "
                f"{payload.get('severity')} (score {payload.get('score')})."
            )
        elif kind == "concluded":
            recorder.status(f"Narrative written ({payload.get('narrative_source')}).")

    recorder.status("Connecting to the MCP servers.")
    case: dict[str, Any] = {}
    async with tools() as connected:
        try:
            run = await connected.run_agent(
                request, planner=planner, approval_mode="defer", progress=progress
            )
        except ConnectionError as error:
            raise InvestigationError(
                f"Could not reach Ollama. Start Ollama and run "
                f"'ollama pull {model_name}', or use the heuristic planner."
            ) from error
        if run.status == "no_indicators" or run.assessment is None:
            raise InvestigationError("The request names no IP, user, host, domain, hash or CVE.")
        if spec.open_case:
            case = await open_case(run.assessment, connected.call)
            if case.get("incident_id"):
                recorder.status(
                    f"Opened case {case['incident_id']} with "
                    f"{len(case.get('approval_requests', []))} approval request(s)."
                )
        knowledge, knowledge_limits = await related_knowledge(run.assessment, connected.call)

    recorder.complete_evidence([evidence_from_engine(e) for e in run.assessment.evidence])
    report = report_from_result(run.assessment)
    report["case_ref"] = case.get("incident_id")
    report["knowledge"] = knowledge
    report["limitations"] = [*knowledge_limits, *report["limitations"]]
    if spec.planner == "ollama":
        report["limitations"].insert(0, "Tool choices were made by a local language model.")
    report["agent"] = {
        "planner": run.planner,
        "narrative": run.narrative,
        "narrative_source": run.narrative_source,
        "grounding": run.grounding,
        "decisions": run.decisions,
        "finish_reason": run.finish_reason,
        "trace": run.trace,
    }
    return report


DEFAULT_RUNNERS: dict[str, Runner] = {"engine": run_engine, "agent": run_agent}


# --- Recording progress -----------------------------------------------------


class DatabaseRecorder:
    """Write each step and piece of evidence in its own short transaction.

    Committing immediately is what makes progress visible to other requests
    (the live stream) while the investigation is still running. The writes
    are small and quick, so doing them synchronously is acceptable here.
    """

    def __init__(self, session_factory: sessionmaker[Session], investigation_id: int) -> None:
        self._factory = session_factory
        self._id = investigation_id
        self._rows_by_engine_id: dict[str, int] = {}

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

    @staticmethod
    def _apply(row: Evidence, item: EvidenceItem) -> None:
        row.source_server = item.source_server
        row.tool = item.tool
        row.entity = item.entity
        row.confidence = item.confidence
        row.summary = item.summary or f"Result of {item.tool}"
        row.observed_at = item.observed_at
        row.references = item.references
        row.data = item.data
        row.raw = item.raw
        row.limitations = item.limitations

    def tool_result(self, item: EvidenceItem) -> None:
        denied = bool(item.error and "denied" in item.error.lower())
        if item.success:
            message = f"Called {item.tool}: {item.summary}"
        elif denied:
            message = f"Blocked {item.tool}: {item.error}"
        else:
            message = f"{item.tool} failed: {item.error or item.summary}"
        self._add_step(
            kind="denied" if denied else "tool_call",
            message=message,
            server=item.source_server,
            tool=item.tool,
            arguments=item.arguments,
            success=item.success,
            duration_ms=item.duration_ms,
        )
        if not item.success:
            return
        with self._factory() as session:
            row = Evidence(investigation_id=self._id)
            self._apply(row, item)
            session.add(row)
            session.commit()
            if item.engine_id:
                self._rows_by_engine_id[item.engine_id] = row.id

    def complete_evidence(self, items: list[EvidenceItem]) -> None:
        """Replace the live summaries with full provenance once the run is over."""
        with self._factory() as session:
            for item in items:
                if not item.success:
                    continue
                row_id = self._rows_by_engine_id.get(item.engine_id or "")
                row = session.get(Evidence, row_id) if row_id else None
                if row is None:
                    row = Evidence(investigation_id=self._id)
                    session.add(row)
                self._apply(row, item)
            session.commit()


# --- Service functions used by the API --------------------------------------


def create_investigation(
    session: Session, data: schemas.InvestigationCreate, max_active: int
) -> Investigation:
    """Queue an investigation, unless `max_active` are already queued or running.

    Counting and adding happen inside one exclusive transaction. Otherwise
    requests arriving together would all count before any of them had added
    its row, and all of them would find a free slot.
    """
    with exclusive(session, START_LOCK_ID):
        if count_active(session) >= max_active:
            raise LimitReachedError
        if data.incident_id is not None and session.get(Incident, data.incident_id) is None:
            raise NotFoundError(f"Incident {data.incident_id} not found.")
        investigation = Investigation(
            incident_id=data.incident_id,
            mode=data.mode,
            status="queued",
            request=data.request.strip(),
            target_ip=str(data.target_ip) if data.target_ip is not None else None,
            target_user=data.target_user,
            open_case=data.open_case,
            planner=(data.planner or "heuristic") if data.mode == "agent" else None,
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


def count_active(session: Session) -> int:
    return (
        session.scalar(
            select(func.count(Investigation.id)).where(
                Investigation.status.in_(("queued", "running"))
            )
        )
        or 0
    )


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
            open_case=investigation.open_case,
            planner=investigation.planner or "heuristic",
        )

    recorder = DatabaseRecorder(session_factory, investigation_id)
    report: dict[str, Any] | None = None
    error: str | None = None
    started = time.perf_counter()
    # An investigation runs for seconds to minutes after the POST that queued it
    # has been answered, so it gets a trace of its own (a new root span, empty
    # parent context) with a *link* back to the request that started it.
    request_span = trace.get_current_span().get_span_context()
    links = [trace.Link(request_span)] if request_span.is_valid else []
    with telemetry.tracer.start_as_current_span(
        f"investigation {spec.mode}",
        context=otel_context.Context(),
        links=links,
        attributes={
            "sentinelx.investigation.id": spec.id,
            "sentinelx.investigation.mode": spec.mode,
            "sentinelx.agent.planner": spec.planner,
        },
    ) as span:
        try:
            raw_report = await runners[spec.mode](spec, recorder)
            report = schemas.InvestigationReport.model_validate(raw_report).model_dump()
            recorder.status("Investigation finished.")
        except Exception as exc:  # record any failure so the investigation never looks stuck
            # Viewers get a plain message and a reference. The reference finds the
            # full error, with its traceback, in the server log.
            reference = secrets.token_hex(4)
            logger.error("Investigation %s failed (reference %s)", spec.id, reference, exc_info=exc)
            reason = str(exc) if isinstance(exc, InvestigationError) else INTERNAL_ERROR
            error = f"{reason} Reference: {reference}"
            recorder.error(error)
            span.record_exception(exc)
            span.set_attribute("sentinelx.error.reference", reference)
            telemetry.mark_error(span, f"{type(exc).__name__}: {exc}")
        outcome = "failed" if error else "completed"
        span.set_attribute("sentinelx.investigation.status", outcome)
        if report is not None:
            span.set_attributes(
                {
                    "sentinelx.verdict": str(report.get("verdict")),
                    "sentinelx.severity": str(report.get("severity")),
                }
            )
    labels = {"sentinelx.investigation.mode": spec.mode, "sentinelx.investigation.status": outcome}
    telemetry.investigations.add(1, labels)
    telemetry.investigation_duration.record(time.perf_counter() - started, labels)

    with session_factory() as session:
        investigation = session.get(Investigation, investigation_id)
        investigation.status = "failed" if error else "completed"
        investigation.report = report
        investigation.error = error
        investigation.finished_at = utcnow()
        if report is not None:
            investigation.verdict = report.get("verdict")
            investigation.severity = report.get("severity")
            investigation.score = report.get("score")
            investigation.case_ref = report.get("case_ref")
            _note_on_incident(session, investigation)
        session.commit()


def _note_on_incident(session: Session, investigation: Investigation) -> None:
    """Tell the linked incident what the investigation concluded.

    The engine's severity is recorded as a note, not applied: a person
    decides whether to change the incident's severity.
    """
    incident = investigation.incident
    if incident is None:
        return
    if investigation.verdict:
        session.add(
            IncidentNote(
                incident=incident,
                kind="investigation",
                message=(
                    f"Investigation {investigation.id} concluded {investigation.verdict}, "
                    f"assessed severity {investigation.severity} (score {investigation.score})."
                ),
                data={"investigation_id": investigation.id},
            )
        )
    if investigation.case_ref and incident.case_ref is None:
        incident.case_ref = investigation.case_ref
        session.add(
            IncidentNote(
                incident=incident,
                kind="case_linked",
                message=f"Linked to case {investigation.case_ref} in the incident response store.",
                data={"case_ref": investigation.case_ref},
            )
        )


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
    "evidence_from_engine",
    "report_from_result",
    "live_agent_tools",
    "live_engine_tools",
    "related_knowledge",
    "run_engine",
    "seeds_for",
    "InvestigationError",
    "InvestigationSpec",
    "LimitReachedError",
    "Runner",
    "count_active",
    "create_investigation",
    "execute_investigation",
    "get_investigation",
    "iter_new_activity",
    "list_investigations",
    "mark_interrupted",
    "run_agent",
]
