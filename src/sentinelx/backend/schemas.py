"""Request and response shapes for the API (Pydantic models).

The database models in models.py describe how data is *stored*; these describe
what goes *over the wire*. Keeping them separate means we can change a table
without breaking the dashboard, and FastAPI uses these classes to validate
input and to generate the OpenAPI contract in docs/api/openapi.json.
"""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from sentinelx.backend.validation import (
    IPAddress,
    RequestModel,
    RowId,
    Timestamp,
    check_details_size,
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


# Size limits for alerts. SentinelX's own detections stay far below them.
UserName = Annotated[str, Field(max_length=256)]
EventId = Annotated[str, Field(max_length=128)]
MAX_DESCRIPTION = 10_000


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Technique(BaseModel):
    id: str = Field(examples=["T1110.001"])
    name: str = Field(examples=["Brute Force: Password Guessing"])


class TechniqueInput(BaseModel):
    id: str = Field(max_length=32, examples=["T1110.001"])
    name: str = Field(max_length=200, examples=["Brute Force: Password Guessing"])


class Health(BaseModel):
    status: Literal["ok", "degraded"]
    database: Literal["ok", "unavailable"]
    version: str
    auth_required: bool


# --- Alerts -----------------------------------------------------------------


class AlertCreate(RequestModel):
    rule: str = Field(min_length=1, max_length=100)
    source: str = Field(default="api", min_length=1, max_length=50)
    severity: Severity
    src_ip: IPAddress | None = None
    users: list[UserName] = Field(default_factory=list, max_length=200)
    first_seen: Timestamp
    last_seen: Timestamp
    techniques: list[TechniqueInput] = Field(default_factory=list, max_length=50)
    event_ids: list[EventId] = Field(default_factory=list, max_length=1000)
    summary: str = Field(min_length=1, max_length=2000)
    details: Annotated[dict[str, Any], AfterValidator(check_details_size)] = Field(
        default_factory=dict, description="Free-form data, at most 64 KB as JSON."
    )


class AlertUpdate(RequestModel):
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


class IncidentCreate(RequestModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=MAX_DESCRIPTION)
    # Leave empty to use the highest severity among the linked alerts.
    severity: Severity | None = None
    alert_ids: list[RowId] = Field(default_factory=list, max_length=1000)


class IncidentUpdate(RequestModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=MAX_DESCRIPTION)
    severity: Severity | None = None
    status: IncidentStatus | None = None


class IncidentAlertLink(RequestModel):
    alert_ids: list[RowId] = Field(min_length=1, max_length=1000)


class NoteCreate(RequestModel):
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


class InvestigationCreate(RequestModel):
    """Start an investigation.

    `engine` mode (the default) runs SentinelX's deterministic investigation
    engine: same input, same result. `agent` mode runs the LangGraph agent,
    whose planner picks tools step by step (`heuristic`, or `ollama` for a
    local language model, which needs Ollama running). Give a
    target IP or user, or a request whose text contains indicators (IPs,
    users, hosts, domains, hashes, CVEs), or both. `playbook` is accepted as
    an old name for `engine`.
    """

    mode: InvestigationMode = "engine"
    request: str = Field(default="", max_length=2000)
    target_ip: IPAddress | None = None
    target_user: str | None = Field(default=None, min_length=1, max_length=100)
    incident_id: RowId | None = None
    open_case: bool = Field(
        default=False,
        description="File a case in the incident response store (with approval requests "
        "for proposed actions) when the verdict is suspicious or malicious.",
    )
    planner: Literal["heuristic", "ollama"] | None = Field(
        default=None,
        description="Agent mode: who picks each tool. heuristic (used when omitted) is "
        "rule-based and needs nothing installed; ollama asks a local language model.",
        # Keep the field optional in generated clients (no default in the schema).
        json_schema_extra=lambda schema: schema.pop("default", None),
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
    # Reference material for the matched techniques: not evidence.
    knowledge: list["RelatedKnowledge"] = Field(default_factory=list)
    agent: "AgentDetails | None" = None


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
    planner: str | None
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


class ApiKeyCreate(RequestModel):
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


class ApprovalDecision(RequestModel):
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


# --- Lookups through the MCP servers (anomalies, threat intel, knowledge) ----


class FeatureExplanation(BaseModel):
    model_config = ConfigDict(extra="allow")
    feature: str
    description: str
    value: float
    baseline_median: float
    robust_z: float


class AnomalyWindow(BaseModel):
    entity: str = Field(description="The source IP the hour of activity belongs to.")
    window_start: datetime
    window_end: datetime
    anomaly_score: float
    is_anomaly: bool
    users: list[str]
    hosts: list[str]
    event_counts: dict[str, int]
    top_features: list[FeatureExplanation]
    event_ids: list[str]
    event_ids_truncated: bool = False


class AnomalyList(BaseModel):
    source: str
    simulated: bool
    interpretation: str
    threshold: float
    windows_scored: int
    anomalous_windows: int
    windows: list[AnomalyWindow]
    model_card: dict[str, Any] | None = None


class IpAnomalies(BaseModel):
    ip: str
    source: str
    simulated: bool
    interpretation: str
    threshold: float
    found: bool
    anomalous_windows: int
    max_anomaly_score: float | None
    windows: list[AnomalyWindow]


IndicatorType = Literal["ip", "domain", "sha256", "cve"]


class ThreatIntelResult(BaseModel):
    """One indicator's (mock) threat-intelligence verdict, in one shape for every type."""

    type: IndicatorType
    value: str
    found: bool
    label: str = Field(examples=["malicious", "suspicious", "unknown", "known_exploited"])
    confidence: int | None
    reason: str
    tags: list[str] = Field(default_factory=list)
    simulated: bool
    source: str
    details: dict[str, Any] = Field(description="The tool's full answer, unmodified.")


class KnowledgeCitation(BaseModel):
    model_config = ConfigDict(extra="allow")
    chunk_id: str
    doc_id: str
    title: str
    section: str | None = None
    source_type: str
    path: str | None = None
    url: str | None = None


class KnowledgePassage(BaseModel):
    rank: int
    score: float
    kind: str = Field(description="Always retrieved_knowledge: reference material, not evidence.")
    text: str
    citation: KnowledgeCitation
    techniques: list[str] = Field(default_factory=list)


class KnowledgeSearch(BaseModel):
    query: str
    notice: str
    count: int
    results: list[KnowledgePassage]


class McpServerHealth(BaseModel):
    model_config = ConfigDict(extra="allow")
    server: str
    description: str
    transport: str
    healthy: bool
    error: str | None
    tools: int
    calls: int
    failures: int


class McpTool(BaseModel):
    model_config = ConfigDict(extra="allow")
    name: str
    server: str
    description: str
    permission_class: str | None = Field(
        default=None, validation_alias="class", description="read, case or response"
    )


class RelatedKnowledge(KnowledgePassage):
    for_technique: str


class AgentDetails(BaseModel):
    planner: str
    narrative: str
    narrative_source: str = Field(description="llm if the model's text passed grounding checks")
    grounding: dict[str, Any]
    decisions: dict[str, str] = Field(
        description="Proposed response actions and their state; pending until a person decides."
    )
    finish_reason: str | None
    trace: list[dict[str, Any]] = Field(description="Each planning step and why it was taken.")


InvestigationReport.model_rebuild()
InvestigationRead.model_rebuild()
