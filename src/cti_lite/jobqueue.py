"""Job queue on PostgreSQL (replaces RabbitMQ). Workers claim jobs with FOR UPDATE SKIP LOCKED."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .models import Job
from .stix import now_utc


def enqueue(session: Session, kind: str, payload: dict | None = None, priority: int = 100,
            max_attempts: int = 3, dedupe: bool = True) -> Job | None:
    """Add a job. With dedupe, a queued or running job of the same kind and payload is reused."""
    payload = payload or {}
    if dedupe:
        existing = session.scalars(
            select(Job).where(Job.kind == kind, Job.payload == payload, Job.status.in_(["queued", "running"])).limit(1)
        ).first()
        if existing:
            return existing
    job = Job(kind=kind, payload=payload, priority=priority, max_attempts=max_attempts, run_after=now_utc())
    session.add(job)
    session.flush()
    return job


def claim(session: Session, worker_id: str, stale_after: timedelta = timedelta(minutes=30)) -> Job | None:
    """Claim the next due job. Jobs left running by a dead worker are picked up again after stale_after."""
    now = now_utc()
    session.execute(
        update(Job).where(Job.status == "running", Job.locked_at < now - stale_after)
        .values(status="queued", locked_by=None, locked_at=None)
    )
    job = session.scalars(
        select(Job).where(Job.status == "queued", Job.run_after <= now)
        .order_by(Job.priority, Job.run_after, Job.id).limit(1).with_for_update(skip_locked=True)
    ).first()
    if job is None:
        return None
    job.status = "running"
    job.locked_by = worker_id
    job.locked_at = now
    job.attempts += 1
    session.flush()
    return job


def complete(session: Session, job: Job) -> None:
    job.status = "done"
    job.finished_at = now_utc()
    job.last_error = None


def fail(session: Session, job: Job, error: str) -> None:
    job.last_error = error[:2000]
    job.locked_by = None
    job.locked_at = None
    if job.attempts >= job.max_attempts:
        job.status = "dead"
        job.finished_at = now_utc()
    else:
        job.status = "queued"
        job.run_after = now_utc() + timedelta(minutes=2 ** job.attempts)
