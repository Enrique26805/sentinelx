"""The investigation data model: evidence, findings, timeline, result.

These classes are the contract between the investigation engine, the AI
agent, the API and the dashboard, so they are typed and validated (Pydantic).

Confidence classes keep facts apart from guesses:
  observed   - read straight from a source record
  derived    - computed from records (counts, patterns)
  external   - reported by (mock) threat intelligence
  hypothesis - an interpretation that needs a person to confirm
"""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Confidence = Literal["observed", "derived", "external", "hypothesis"]
Severity = Literal["low", "medium", "high", "critical"]
Verdict = Literal["benign", "suspicious", "malicious", "inconclusive"]
EntityType = Literal["ip", "user", "host", "domain", "sha256", "cve"]


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Entity(BaseModel):
    type: EntityType
    value: str

    def key(self) -> tuple[str, str]:
        return (self.type, self.value)


class Evidence(BaseModel):
    """One tool result, with full provenance."""

    id: str
    source_server: str
    tool: str
    arguments: dict[str, Any]
    collected_at: str = Field(default_factory=utc_now)
    success: bool
    summary: str
    record_ids: list[str] = Field(default_factory=list)
    observed_from: str | None = None
    observed_to: str | None = None
    data: Any = None
    error: str | None = None
    duration_ms: float = 0.0


class Finding(BaseModel):
    """A conclusion drawn from evidence. Points feed the severity score."""

    id: str
    title: str
    detail: str
    confidence: Confidence
    points: int
    techniques: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    entities: list[Entity] = Field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    record_ids: list[str] = Field(default_factory=list)
    benign_context: bool = False


class TimelineEntry(BaseModel):
    timestamp: str
    end: str | None = None
    source: Literal["auth", "endpoint", "network", "threat_intel", "case"]
    host: str | None = None
    actor: str | None = None
    description: str
    record_ids: list[str] = Field(default_factory=list)
    evidence_id: str | None = None
    technique: str | None = None
    severity: str | None = None


class TechniqueMapping(BaseModel):
    id: str
    name: str
    tactic: str
    evidence_ids: list[str] = Field(default_factory=list)


class RecommendedAction(BaseModel):
    action: str
    target: str
    justification: str
    requires_approval: bool = True


class Reference(BaseModel):
    """Retrieved knowledge (RAG): background reading, never evidence about this case."""

    doc_id: str
    title: str
    section: str | None = None
    source_type: str
    path: str | None = None
    url: str | None = None
    text: str
    techniques: list[str] = Field(default_factory=list)
    query: str
    score: float | None = None


class InvestigationResult(BaseModel):
    seed: list[Entity]
    started_at: str
    finished_at: str
    verdict: Verdict
    severity: Severity
    score: int
    severity_rationale: list[str]
    summary: str
    entities: list[Entity]
    evidence: list[Evidence]
    findings: list[Finding]
    timeline: list[TimelineEntry]
    techniques: list[TechniqueMapping]
    recommended_actions: list[RecommendedAction]
    limitations: list[str]
    tool_calls: int
    unavailable_servers: list[str] = Field(default_factory=list)
    incident_id: str | None = None
    references: list[Reference] = Field(default_factory=list)
