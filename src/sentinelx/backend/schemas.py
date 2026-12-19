"""Request and response shapes for the API (Pydantic models).

The database models in models.py describe how data is *stored*; these describe
what goes *over the wire*. Keeping them separate means we can change a table
without breaking the dashboard, and FastAPI uses these classes to validate
input and to generate the OpenAPI contract in docs/api/openapi.json.
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
    model_validator,
)

from sentinelx.investigation import models as engine_models
from sentinelx.investigation.iocs import extract

Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["new", "triaged", "closed"]
IncidentStatus = Literal["open", "investigating", "contained", "resolved", "closed"]
InvestigationMode = Literal["engine", "agent"]
Verdict = Literal["benign", "suspicious", "malicious", "inconclusive"]
InvestigationStatus = Literal["queued", "running", "completed", "failed"]
Confidence = Literal["observed", "derived", "external", "hypothesis"]
StepKind = Literal["status", "tool_call", "denied", "error"]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Technique(BaseModel):
    id: str = Field(examples=["T1110.001"])
    name: str = Field(examples=["Brute Force: Password Guessing"])


class Health(BaseModel):
    status: Literal["ok", "degraded"]
    database: Literal["ok", "unavailable"]
    version: str
    auth_required: bool


# --- Alerts -----------------------------------------------------------------


class AlertCreate(BaseModel):
    rule: str = Field(min_length=1, max_length=100)
    source: str = Field(default="api", min_length=1, max_length=50)
    severity: Severity
    src_ip: IPvAnyAddress | None = None
    users: list[str] = Field(default_factory=list)
    first_seen: datetime
    last_seen: datetime
    techniques: list[Technique] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    summary: str = Field(min_length=1)
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("first_seen", "last_seen")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamp must include a timezone, for example 'Z'")
        return value


class AlertUpdate(BaseModel):
    status: AlertStatus


class AlertRead(ORMModel):
    id: int
    fingerprint: str
    rule: str
    source: str
    severity: Severity
    status: AlertStatus
    src_ip: str | None
    users: list[str]
    first_seen: datetime
    last_seen: datetime
    techniques: list[Technique]
    event_ids: list[str]
    summary: str
    details: dict[str, Any]
    created_at: datetime
    incident_id: int | None


class AlertPage(BaseModel):
    items: list[AlertRead]
    total: int
    limit: int
    offset: int


class AlertImportResult(BaseModel):
    events_scanned: int
    created: int
    skipped_duplicates: int
    alert_ids: list[int]


# --- Incidents --------------------------------------------------------------


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = ""
    # Leave empty to use the highest severity among the linked alerts.
    severity: Severity | None = None
    alert_ids: list[int] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    severity: Severity | None = None
    status: IncidentStatus | None = None


class IncidentAlertLink(BaseModel):
    alert_ids: list[int] = Field(min_length=1)


class NoteCreate(BaseModel):
    message: str = Field(min_length=1, max_length=5000)


class NoteRead(ORMModel):
    id: int
    incident_id: int
    created_at: datetime
    kind: str
    message: str
    data: dict[str, Any]


class IncidentSummary(ORMModel):
    id: int
    title: str
    severity: Severity
    status: IncidentStatus
    case_ref: str | None
    created_at: datetime
    updated_at: datetime
    alert_count: int


class IncidentRead(ORMModel):
    id: int
    title: str
    description: str
    severity: Severity
    status: IncidentStatus
    case_ref: str | None
    created_at: datetime
    updated_at: datetime
    alerts: list[AlertRead]
    notes: list[NoteRead]


class IncidentPage(BaseModel):
    items: list[IncidentSummary]
    total: int
    limit: int
    offset: int


# --- Timeline ---------------------------------------------------------------

TimelineKind = Literal["alert", "note", "investigation", "evidence", "event"]


class TimelineEntry(BaseModel):
    timestamp: datetime
    kind: TimelineKind
    title: str
    detail: str = ""
    source: str
    ref_type: str
    ref_id: int


class Timeline(BaseModel):
    incident_id: int
    entries: list[TimelineEntry]


# --- Investigations ---------------------------------------------------------


class InvestigationCreate(BaseModel):
    """Start an investigation.

    `engine` mode (the default) runs SentinelX's deterministic investigation
    engine: no AI model, same input gives the same result. `agent` mode lets
    the local LangGraph agent choose tools and needs Ollama running. Give a
    target IP or user, or a request whose text contains indicators (IPs,
    users, hosts, domains, hashes, CVEs), or both. `playbook` is accepted as
    an old name for `engine`.
    """

    mode: InvestigationMode = "engine"
    request: str = Field(default="", max_length=2000)
    target_ip: IPvAnyAddress | None = None
    target_user: str | None = Field(default=None, min_length=1, max_length=100)
    incident_id: int | None = None
    open_case: bool = Field(
        default=False,
        description="Engine mode: file a case in the incident response store when the "
        "verdict is suspicious or malicious.",
    )

    @field_validator("mode", mode="before")
    @classmethod
    def accept_old_mode_name(cls, value: Any) -> Any:
        return "engine" if value == "playbook" else value

    @model_validator(mode="after")
    def require_target(self) -> "InvestigationCreate":
        has_target = self.target_ip is not None or self.target_user is not None
        if self.mode == "engine" and not has_target and not extract(self.request):
            raise ValueError(
                "engine mode needs target_ip, target_user, or a request naming an indicator"
            )
        if self.mode == "agent" and not (self.request.strip() or has_target):
            raise ValueError("agent mode needs a request or a target")
        return self


# The engine's own models are reused here, so the API and the engine cannot
# disagree about their shape. Subclasses only give them clear schema names.
class Finding(engine_models.Finding):
    pass


class TechniqueMapping(engine_models.TechniqueMapping):
    pass


class AttackTimelineEntry(engine_models.TimelineEntry):
    pass


class ProposedAction(engine_models.RecommendedAction):
    pass


class EntityRef(engine_models.Entity):
    pass


class KnowledgeReference(engine_models.Reference):
    """Retrieved background reading (RAG). Not evidence about the case."""


class InvestigationReport(BaseModel):
    summary: str
    facts: list[str]
    hypotheses: list[str]
    recommended_actions: list[str]
    limitations: list[str] = Field(default_factory=list)
    # Response actions the agent wanted; never executed, only recorded.
    pending_actions: list[dict[str, Any]] = Field(default_factory=list)
    # Filled by the engine runner (empty for the agent runner).
    verdict: Verdict | None = None
    severity: Severity | None = None
    score: int | None = None
    severity_rationale: list[str] = Field(default_factory=list)
    entities: list[EntityRef] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    techniques: list[TechniqueMapping] = Field(default_factory=list)
    timeline: list[AttackTimelineEntry] = Field(default_factory=list)
    proposed_actions: list[ProposedAction] = Field(default_factory=list)
    unavailable_servers: list[str] = Field(default_factory=list)
    case_ref: str | None = None
    tool_calls: int | None = None
    references: list[KnowledgeReference] = Field(default_factory=list)


class StepRead(ORMModel):
    id: int
    seq: int
    created_at: datetime
    kind: StepKind
    message: str
    server: str | None
    tool: str | None
    arguments: dict[str, Any]
    success: bool | None
    duration_ms: int | None


class EvidenceRead(ORMModel):
    id: int
    investigation_id: int
    source_server: str
    tool: str
    entity: str | None
    confidence: Confidence
    summary: str
    observed_at: datetime | None
    collected_at: datetime
    references: list[str]
    data: dict[str, Any]
    raw: Any
    limitations: str


class InvestigationSummary(ORMModel):
    id: int
    incident_id: int | None
    mode: InvestigationMode
    status: InvestigationStatus
    request: str
    target_ip: str | None
    target_user: str | None
    open_case: bool
    verdict: Verdict | None
    severity: Severity | None
    score: int | None
    case_ref: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None


class InvestigationRead(InvestigationSummary):
    report: InvestigationReport | None
    steps: list[StepRead]
    evidence: list[EvidenceRead]


class InvestigationPage(BaseModel):
    items: list[InvestigationSummary]
    total: int
    limit: int
    offset: int


# --- Access control ---------------------------------------------------------

Role = Literal["viewer", "analyst", "admin"]


class WhoAmI(BaseModel):
    name: str
    role: Role
    authenticated: bool
    auth_required: bool


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    role: Role


class ApiKeyRead(ORMModel):
    id: int
    name: str
    role: Role
    prefix: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class ApiKeyCreated(ApiKeyRead):
    key: str = Field(description="The secret key. It is shown only once; store it safely.")


class AuditEventRead(ORMModel):
    id: int
    created_at: datetime
    actor: str
    role: Role
    action: str
    target: str
    detail: dict[str, Any]


class AuditPage(BaseModel):
    items: list[AuditEventRead]
    total: int
    limit: int
    offset: int


# --- Case files and approvals (Incident Response MCP server's store) --------

ApprovalStatus = Literal["pending", "approved", "rejected"]


class Approval(BaseModel):
    id: str
    incident_id: str = Field(description="The case ID in the incident response store.")
    action: str
    target: str
    justification: str
    status: ApprovalStatus
    requested_at: datetime
    requested_by: str
    decided_at: datetime | None = None
    decided_by: str | None = None
    decision_note: str | None = None
    investigation_id: int | None = Field(
        default=None, description="The backend investigation that filed this case, if any."
    )


class ApprovalDecision(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=2000)


class CaseSummary(BaseModel):
    id: str
    title: str
    status: str
    severity: Severity
    created_at: datetime
    updated_at: datetime


class CaseNote(BaseModel):
    created_at: datetime
    author: str
    note: str


class CaseRead(CaseSummary):
    summary: str
    severity_rationale: str | None = None
    indicators: list[str]
    notes: list[CaseNote]
    evidence: list[dict[str, Any]]
    approvals: list[Approval]
