"""Database tables for SentinelX.

Vocabulary, because these words are easy to mix up:
  alert    - one finding from a detection rule ("10 failures on jsmith in 5 min")
  incident - a case an analyst works on; it groups one or more related alerts
  note     - an entry in an incident's history (status change, comment, link)

Every table has an integer primary key `id`. Foreign keys (`incident_id`)
point at another table's primary key, which is how rows relate to each other.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sentinelx.backend.db import Base, JSONType, UTCDateTime, utcnow

SEVERITIES = ("low", "medium", "high", "critical")
ALERT_STATUSES = ("new", "triaged", "closed")
INCIDENT_STATUSES = ("open", "investigating", "contained", "resolved", "closed")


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
