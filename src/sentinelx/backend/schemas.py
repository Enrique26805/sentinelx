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

Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["new", "triaged", "closed"]
IncidentStatus = Literal["open", "investigating", "contained", "resolved", "closed"]
InvestigationMode = Literal["playbook", "agent"]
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
    created_at: datetime
    updated_at: datetime
    alert_count: int


class IncidentRead(ORMModel):
    id: int
    title: str
    description: str
    severity: Severity
    status: IncidentStatus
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

TimelineKind = Literal["alert", "note", "investigation", "evidence"]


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

    `playbook` mode runs a fixed, deterministic sequence of read-only tools and
    needs no AI model. `agent` mode lets the local LangGraph agent choose tools
    and needs Ollama running. Give a target IP or user (playbook), or a
    natural-language request (agent), or both.
    """

    mode: InvestigationMode = "playbook"
    request: str = Field(default="", max_length=2000)
    target_ip: IPvAnyAddress | None = None
    target_user: str | None = Field(default=None, min_length=1, max_length=100)
    incident_id: int | None = None

    @model_validator(mode="after")
    def require_target(self) -> "InvestigationCreate":
        if self.mode == "playbook" and self.target_ip is None and self.target_user is None:
            raise ValueError("playbook mode needs target_ip or target_user")
        if self.mode == "agent" and not (self.request.strip() or self.target_ip):
            raise ValueError("agent mode needs a request or a target_ip")
        return self


class InvestigationReport(BaseModel):
    summary: str
    facts: list[str]
    hypotheses: list[str]
    recommended_actions: list[str]
    limitations: list[str] = Field(default_factory=list)
    # Response actions the agent wanted; never executed, only recorded.
    pending_actions: list[dict[str, Any]] = Field(default_factory=list)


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
