"""Database tables. STIX objects live whole in JSONB; a few columns are pulled out for speed."""

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


class StixObject(Base):
    __tablename__ = "objects"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    type: Mapped[str] = mapped_column(Text, index=True)
    name: Mapped[str | None] = mapped_column(Text)
    tlp: Mapped[str] = mapped_column(Text, default="clear")
    # Only indicators carry a score; other objects keep NULL.
    score: Mapped[int | None] = mapped_column(Integer, index=True)
    # active | expired | allowlisted | revoked
    status: Mapped[str] = mapped_column(Text, default="active", index=True)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    observable_type: Mapped[str | None] = mapped_column(Text)
    stix_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    data: Mapped[dict] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (Index("ix_objects_type_updated", "type", "updated_at"),)


class Observable(Base):
    """Lookup index: (type, canonical value) -> indicator (or vulnerability) id."""

    __tablename__ = "observables"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    type: Mapped[str] = mapped_column(Text)
    value_norm: Mapped[str] = mapped_column(Text)
    object_id: Mapped[str] = mapped_column(Text, ForeignKey("objects.id", ondelete="CASCADE"), index=True)
    sco_id: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (UniqueConstraint("type", "value_norm", name="uq_observables_type_value"),)


class Relationship(Base):
    """Edge table mirroring STIX relationship objects, for fast graph walks."""

    __tablename__ = "relationships"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    source_ref: Mapped[str] = mapped_column(Text, index=True)
    relationship_type: Mapped[str] = mapped_column(Text)
    target_ref: Mapped[str] = mapped_column(Text, index=True)


class Source(Base):
    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    kind: Mapped[str] = mapped_column(String(50))
    # Non-secret settings. Secrets are referenced by environment variable name.
    config: Mapped[dict] = mapped_column(JSONB, default=dict)
    reliability: Mapped[str] = mapped_column(String(1), default="C")
    default_confidence: Mapped[int] = mapped_column(Integer, default=50)
    default_tlp: Mapped[str] = mapped_column(Text, default="clear")
    interval_minutes: Mapped[int] = mapped_column(Integer, default=60)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    terms: Mapped[str | None] = mapped_column(Text)
    cursor: Mapped[dict] = mapped_column(JSONB, default=dict)
    identity_id: Mapped[str | None] = mapped_column(Text)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    items_last_run: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Provenance(Base):
    __tablename__ = "provenance"

    object_id: Mapped[str] = mapped_column(Text, ForeignKey("objects.id", ondelete="CASCADE"), primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    confidence: Mapped[int] = mapped_column(Integer, default=50)


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scopes: Mapped[list] = mapped_column(JSONB, default=list)
    tlp_max: Mapped[str] = mapped_column(Text, default="amber")
    ip_allowlist: Mapped[list] = mapped_column(JSONB, default=list)
    webhook_url: Mapped[str | None] = mapped_column(Text)
    webhook_secret: Mapped[str | None] = mapped_column(Text)
    last_nudged_seq: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Sighting(Base):
    __tablename__ = "sightings"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    object_id: Mapped[str] = mapped_column(Text, ForeignKey("objects.id", ondelete="CASCADE"), index=True)
    api_key_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("api_keys.id", ondelete="SET NULL"))
    # true_positive | false_positive | seen
    verdict: Mapped[str] = mapped_column(Text)
    count: Mapped[int] = mapped_column(Integer, default=1)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    alert_ref: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Event(Base):
    """Append-only change log. seq is the sync cursor."""

    __tablename__ = "events"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    object_id: Mapped[str] = mapped_column(Text, index=True)
    # upsert | remove
    action: Mapped[str] = mapped_column(Text)
    reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Job(Base):
    __tablename__ = "jobs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(Text)
    payload: Mapped[dict] = mapped_column(JSONB, default=dict)
    priority: Mapped[int] = mapped_column(Integer, default=100)
    # queued | running | done | dead
    status: Mapped[str] = mapped_column(Text, default="queued", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    run_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    locked_by: Mapped[str | None] = mapped_column(Text)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_jobs_claim", "status", "priority", "run_after"),)


class AllowlistEntry(Base):
    __tablename__ = "allowlist"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # ipv4 | ipv6 | domain | cidr | url | md5 | sha1 | sha256 | email
    type: Mapped[str] = mapped_column(Text)
    value: Mapped[str] = mapped_column(Text)
    include_subdomains: Mapped[bool] = mapped_column(Boolean, default=False)
    reason: Mapped[str | None] = mapped_column(Text)
    # active | pending (proposed by a false positive report, waiting for an admin)
    status: Mapped[str] = mapped_column(Text, default="active")
    origin: Mapped[str] = mapped_column(Text, default="admin")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (UniqueConstraint("type", "value", name="uq_allowlist_type_value"),)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    api_key_id: Mapped[int | None] = mapped_column(Integer)
    actor: Mapped[str | None] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text)
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)


class KeyValue(Base):
    __tablename__ = "kv"

    key: Mapped[str] = mapped_column(Text, primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, default=dict)
