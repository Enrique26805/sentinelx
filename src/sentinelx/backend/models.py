"""Database tables for SentinelX.

Vocabulary, because these words are easy to mix up:
  alert    - one finding from a detection rule ("10 failures on jsmith in 5 min")
  incident - a case an analyst works on; it groups one or more related alerts
  note     - an entry in an incident's history (status change, comment, link)
  investigation - one run of the investigation workflow (playbook or AI agent)
  step     - one thing an investigation did, such as a tool call, in order
  evidence - one piece of information an investigation collected, with where
             it came from (provenance) and how much to trust it (confidence)
  API key  - a secret that identifies a caller and their role
  audit event - a permanent record of who changed what through the API

Every table has an integer primary key `id`. Foreign keys (`incident_id`)
point at another table's primary key, which is how rows relate to each other.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sentinelx.backend.db import Base, JSONType, UTCDateTime, utcnow

SEVERITIES = ("low", "medium", "high", "critical")
ALERT_STATUSES = ("new", "triaged", "closed")
INCIDENT_STATUSES = ("open", "investigating", "contained", "resolved", "closed")
INVESTIGATION_MODES = ("engine", "agent")
INVESTIGATION_STATUSES = ("queued", "running", "completed", "failed")
# observed: read straight from a record; derived: computed from records;
# external: from threat intelligence; hypothesis: an interpretation.
CONFIDENCE_CLASSES = ("observed", "derived", "external", "hypothesis")
# Each role can do everything the roles before it can.
ROLES = ("viewer", "analyst", "admin")


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, onupdate=utcnow)
    # The ID of the matching case file in the Incident Response MCP server's
    # store (for example "INC-0001"). We keep a reference, not a copy, so the
    # two stores cannot drift apart.
    case_ref: Mapped[str | None] = mapped_column(String(32), unique=True)

    alerts: Mapped[list["Alert"]] = relationship(back_populates="incident", order_by="Alert.id")
    notes: Mapped[list["IncidentNote"]] = relationship(
        back_populates="incident",
        order_by="IncidentNote.id",
        cascade="all, delete-orphan",
    )


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # A stable hash of rule + source IP + first_seen, so importing the same
    # detection twice does not create a duplicate alert.
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    rule: Mapped[str] = mapped_column(String(100), index=True)
    source: Mapped[str] = mapped_column(String(50), default="detections")
    severity: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="new", index=True)
    src_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    users: Mapped[list[str]] = mapped_column(JSONType, default=list)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime())
    techniques: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    event_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    summary: Mapped[str] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    # The alert exactly as the detection produced it. We never edit this, so
    # the original evidence survives even if fields above are normalised.
    raw: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), index=True
    )

    incident: Mapped[Incident | None] = relationship(back_populates="alerts")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    # "created", "status_change", "severity_change", "alert_linked" or "comment"
    kind: Mapped[str] = mapped_column(String(32))
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)

    incident: Mapped[Incident] = relationship(back_populates="notes")


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), index=True
    )
    mode: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    request: Mapped[str] = mapped_column(Text, default="")
    target_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    target_user: Mapped[str | None] = mapped_column(String(100), index=True)
    # Ask the engine to file a case in the incident response store if it
    # concludes the activity is suspicious or malicious.
    open_case: Mapped[bool] = mapped_column(Boolean, default=False)
    # Agent mode only: "heuristic" (rule-based) or "ollama" (local language model).
    planner: Mapped[str | None] = mapped_column(String(16))
    # Copied out of the report so lists can show and filter them cheaply.
    verdict: Mapped[str | None] = mapped_column(String(16), index=True)
    severity: Mapped[str | None] = mapped_column(String(16))
    score: Mapped[int | None] = mapped_column(Integer)
    case_ref: Mapped[str | None] = mapped_column(String(32))
    # Facts, hypotheses and recommended actions, kept apart on purpose.
    report: Mapped[dict[str, Any] | None] = mapped_column(JSONType)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    incident: Mapped[Incident | None] = relationship()
    steps: Mapped[list["InvestigationStep"]] = relationship(
        back_populates="investigation",
        order_by="InvestigationStep.seq",
        cascade="all, delete-orphan",
    )
    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="investigation",
        order_by="Evidence.id",
        cascade="all, delete-orphan",
    )


class InvestigationStep(Base):
    __tablename__ = "investigation_steps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    seq: Mapped[int] = mapped_column(Integer)  # 1, 2, 3... within one investigation
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    # "status", "tool_call", "denied" or "error"
    kind: Mapped[str] = mapped_column(String(16))
    message: Mapped[str] = mapped_column(Text)
    server: Mapped[str | None] = mapped_column(String(100))
    tool: Mapped[str | None] = mapped_column(String(100))
    arguments: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    success: Mapped[bool | None] = mapped_column(Boolean)
    duration_ms: Mapped[int | None] = mapped_column(Integer)

    investigation: Mapped[Investigation] = relationship(back_populates="steps")


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    source_server: Mapped[str] = mapped_column(String(100))
    tool: Mapped[str] = mapped_column(String(100))
    # The indicator or entity the evidence is about: an IP, a user, a host.
    entity: Mapped[str | None] = mapped_column(String(256), index=True)
    confidence: Mapped[str] = mapped_column(String(16))
    summary: Mapped[str] = mapped_column(Text)
    observed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())  # when it happened
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    # Source record IDs (for example SIEM event IDs) so anyone can re-check it.
    references: Mapped[list[str]] = mapped_column(JSONType, default=list)
    data: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # normalised view
    raw: Mapped[Any] = mapped_column(JSONType, default=dict)  # the tool result, unmodified
    limitations: Mapped[str] = mapped_column(Text, default="")

    investigation: Mapped[Investigation] = relationship(back_populates="evidence")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(16))
    # The first characters of the key, safe to show so people can tell keys apart.
    prefix: Mapped[str] = mapped_column(String(16))
    # SHA-256 of the key. The key itself is shown once and never stored.
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(128))
    detail: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
