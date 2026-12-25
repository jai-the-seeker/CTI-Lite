"""Scheduler and worker: queues due feeds, runs jobs, decays scores, nudges LogManthan webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import socket
import time
from datetime import timedelta

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import ingest, jobqueue
from .config import Settings, get_settings
from .connectors import get_connector
from .connectors.base import build_client
from .db import session_scope
from .models import ApiKey, AuditLog, Event, Job, KeyValue, Source
from .stix import now_utc

log = logging.getLogger(__name__)


def schedule_due_sources(session: Session) -> int:
    now = now_utc()
    due = session.scalars(select(Source).where(
        Source.enabled.is_(True), (Source.next_run_at.is_(None)) | (Source.next_run_at <= now))).all()
    for src in due:
        jobqueue.enqueue(session, "pull_source", {"source_id": src.id})
        src.next_run_at = now + timedelta(minutes=max(1, src.interval_minutes))
    return len(due)


def schedule_decay(session: Session, settings: Settings) -> bool:
    kv = session.get(KeyValue, "last_decay")
    now = now_utc()
    last = kv.value.get("at") if kv else None
    if last and now.timestamp() - float(last) < settings.decay_interval_hours * 3600:
        return False
    jobqueue.enqueue(session, "decay", {}, priority=200)
    if kv is None:
        session.add(KeyValue(key="last_decay", value={"at": now.timestamp()}))
    else:
        kv.value = {"at": now.timestamp()}
    return True


def run_source(session: Session, source: Source, settings: Settings, client: httpx.Client | None = None) -> dict:
    """Pull one feed and push its records through the pipeline. Raises on failure."""
    own_client = client is None
    client = client or build_client(settings)
    source.last_run_at = now_utc()
    try:
        connector = get_connector(source, settings, client)
        result = connector.pull(dict(source.cursor or {}))
        stats = ingest.ingest_records(session, source, result.records) if result.records else ingest.IngestStats()
        if result.stix_objects:
            s2 = ingest.ingest_stix(session, source, result.stix_objects)
            for k in ("received", "stored", "rejected", "allowlisted", "events"):
                setattr(stats, k, getattr(stats, k) + getattr(s2, k))
            stats.errors += s2.errors
        source.cursor = result.cursor or source.cursor
        source.last_success_at = now_utc()
        source.last_error = None
        source.items_last_run = stats.stored
        summary = stats.as_dict() | {"notes": result.notes, "sample_errors": stats.errors[:5]}
        session.add(AuditLog(actor="worker", action="pull_source", detail={"source": source.name} | summary))
        return summary
    finally:
        if own_client:
            client.close()


def process_job(session: Session, job: Job, settings: Settings) -> dict:
    if job.kind == "pull_source":
        src = session.get(Source, job.payload.get("source_id"))
        if src is None:
            return {"skipped": "source deleted"}
        return run_source(session, src, settings)
    if job.kind == "decay":
        return ingest.decay_all(session)
    raise ValueError(f"unknown job kind {job.kind!r}")


def nudge_webhooks(session: Session, settings: Settings, client: httpx.Client | None = None) -> int:
    """Tell each LogManthan deployment with a webhook that new data is ready. No intel is sent."""
    latest = session.scalar(select(func.max(Event.seq))) or 0
    keys = session.scalars(select(ApiKey).where(ApiKey.revoked_at.is_(None), ApiKey.webhook_url.is_not(None),
                                                ApiKey.last_nudged_seq < latest)).all()
    if not keys:
        return 0
    own = client is None
    client = client or httpx.Client(timeout=settings.webhook_timeout, headers={"User-Agent": settings.user_agent})
    sent = 0
    try:
        for key in keys:
            body = json.dumps({"event": "new_data", "latest_seq": latest}, separators=(",", ":")).encode()
            sig = hmac.new((key.webhook_secret or "").encode(), body, hashlib.sha256).hexdigest()
            try:
                r = client.post(key.webhook_url, content=body, headers={
                    "Content-Type": "application/json", "X-CTI-Lite-Signature": f"sha256={sig}"})
                if r.status_code < 400:
                    key.last_nudged_seq = latest
                    sent += 1
                else:
                    log.warning("webhook %s answered %s", key.name, r.status_code)
            except httpx.HTTPError as exc:
                log.warning("webhook %s failed: %s", key.name, exc)
    finally:
        if own:
            client.close()
    return sent


def run_once(settings: Settings | None = None, worker_id: str | None = None, max_jobs: int = 10) -> int:
    """One scheduler tick plus up to max_jobs jobs. Returns the number of jobs processed."""
    settings = settings or get_settings()
    worker_id = worker_id or f"{socket.gethostname()}:{os.getpid()}"
    with session_scope() as s:
        schedule_due_sources(s)
        schedule_decay(s, settings)
    done = 0
    for _ in range(max_jobs):
        with session_scope() as s:
            job = jobqueue.claim(s, worker_id)
            if job is None:
                break
            job_id = job.id
        with session_scope() as s:
            job = s.get(Job, job_id)
            try:
                with s.begin_nested():
                    result = process_job(s, job, settings)
                jobqueue.complete(s, job)
                log.info("job %s %s done: %s", job.id, job.kind, result)
            except Exception as exc:
                log.warning("job %s %s failed: %s", job.id, job.kind, exc)
                jobqueue.fail(s, job, f"{type(exc).__name__}: {exc}")
                if job.kind == "pull_source":
                    src = s.get(Source, job.payload.get("source_id"))
                    if src is not None:
                        src.last_error = str(exc)[:1000]
                        src.last_run_at = now_utc()
        done += 1
    if done:
        with session_scope() as s:
            nudge_webhooks(s, settings)
    return done


def run_forever(settings: Settings | None = None) -> None:
    settings = settings or get_settings()
    log.info("worker started")
    while True:
        try:
            n = run_once(settings)
        except Exception:
            log.exception("worker tick failed")
            n = 0
        if n == 0:
            time.sleep(settings.worker_poll_seconds)
