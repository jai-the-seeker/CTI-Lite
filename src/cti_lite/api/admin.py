"""Admin API (scope admin): feeds, allowlist, uploads. Keys are managed with the CLI."""

from __future__ import annotations

import csv
import io
import json

from fastapi import APIRouter, Depends, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import ingest, jobqueue, stix
from ..auth import Caller, require
from ..config import get_settings
from ..connectors import registry
from ..db import get_db
from ..models import AllowlistEntry, AuditLog, Source
from ..records import Record
from ..sources import get_or_create_upload_source

router = APIRouter(prefix="/v1/admin")


class SourceIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    kind: str
    config: dict = Field(default_factory=dict)
    reliability: str = Field(default="C", pattern="^[A-F]$")
    default_confidence: int = Field(default=50, ge=0, le=100)
    default_tlp: str = "clear"
    interval_minutes: int = Field(default=60, ge=1)
    enabled: bool = True
    terms: str | None = None


class SourcePatch(BaseModel):
    config: dict | None = None
    reliability: str | None = Field(default=None, pattern="^[A-F]$")
    default_confidence: int | None = Field(default=None, ge=0, le=100)
    default_tlp: str | None = None
    interval_minutes: int | None = Field(default=None, ge=1)
    enabled: bool | None = None
    terms: str | None = None


class AllowIn(BaseModel):
    type: str
    value: str
    include_subdomains: bool = False
    reason: str | None = None


def _source_out(s: Source) -> dict:
    return {"id": s.id, "name": s.name, "kind": s.kind, "config": s.config, "reliability": s.reliability,
            "default_confidence": s.default_confidence, "default_tlp": s.default_tlp,
            "interval_minutes": s.interval_minutes, "enabled": s.enabled, "terms": s.terms,
            "last_run_at": stix.ts(s.last_run_at), "last_success_at": stix.ts(s.last_success_at),
            "last_error": s.last_error, "items_last_run": s.items_last_run, "next_run_at": stix.ts(s.next_run_at)}


def _audit(session: Session, caller: Caller, action: str, detail: dict) -> None:
    session.add(AuditLog(api_key_id=caller.key_id, actor=caller.name, action=action, detail=detail))


@router.get("/sources")
def list_sources(caller: Caller = Depends(require("admin")), session: Session = Depends(get_db)):
    return {"sources": [_source_out(s) for s in session.scalars(select(Source).order_by(Source.name)).all()],
            "kinds": {k: v.description for k, v in sorted(registry.items())}}


@router.post("/sources", status_code=201)
def create_source(body: SourceIn, caller: Caller = Depends(require("admin")), session: Session = Depends(get_db)):
    if body.kind not in registry:
        raise HTTPException(422, f"unknown kind {body.kind!r}")
    if session.scalars(select(Source).where(Source.name == body.name)).first():
        raise HTTPException(409, "a source with that name exists")
    try:
        tlp = stix.normalize_tlp(body.default_tlp)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    src = Source(**(body.model_dump() | {"default_tlp": tlp}))
    session.add(src)
    session.flush()
    _audit(session, caller, "source.create", {"name": src.name, "kind": src.kind})
    session.commit()
    return _source_out(src)


@router.patch("/sources/{source_id}")
def update_source(source_id: int, body: SourcePatch, caller: Caller = Depends(require("admin")),
                  session: Session = Depends(get_db)):
    src = session.get(Source, source_id)
    if src is None:
        raise HTTPException(404, "not found")
    changes = body.model_dump(exclude_none=True)
    if "default_tlp" in changes:
        changes["default_tlp"] = stix.normalize_tlp(changes["default_tlp"])
    for k, v in changes.items():
        setattr(src, k, v)
    _audit(session, caller, "source.update", {"name": src.name, "fields": sorted(changes)})
    session.commit()
    return _source_out(src)


@router.post("/sources/{source_id}/run", status_code=202)
def run_source_now(source_id: int, caller: Caller = Depends(require("admin")), session: Session = Depends(get_db)):
    src = session.get(Source, source_id)
    if src is None:
        raise HTTPException(404, "not found")
    job = jobqueue.enqueue(session, "pull_source", {"source_id": src.id}, priority=10)
    _audit(session, caller, "source.run", {"name": src.name})
    session.commit()
    return {"job_id": job.id, "status": job.status}


@router.get("/allowlist")
def list_allowlist(caller: Caller = Depends(require("admin")), session: Session = Depends(get_db)):
    rows = session.scalars(select(AllowlistEntry).order_by(AllowlistEntry.status.desc(), AllowlistEntry.id)).all()
    return {"entries": [{"id": e.id, "type": e.type, "value": e.value, "include_subdomains": e.include_subdomains,
                         "status": e.status, "reason": e.reason, "origin": e.origin} for e in rows]}


def add_allowlist_entry(session: Session, type_: str, value: str, include_subdomains: bool, reason: str | None,
                        origin: str) -> AllowlistEntry:
    if type_ == "cidr":
        import ipaddress

        value = str(ipaddress.ip_network(value, strict=False))
    else:
        t = stix.canonical_type(type_)
        if t is None:
            raise ValueError(f"unsupported type {type_!r}")
        type_, value = t, stix.canonicalize(t, value)
    row = session.scalars(select(AllowlistEntry).where(AllowlistEntry.type == type_, AllowlistEntry.value == value)).first()
    if row is None:
        row = AllowlistEntry(type=type_, value=value)
        session.add(row)
    row.include_subdomains, row.reason, row.status, row.origin = include_subdomains, reason, "active", origin
    session.flush()
    return row


@router.post("/allowlist", status_code=201)
def add_allowlist(body: AllowIn, caller: Caller = Depends(require("admin")), session: Session = Depends(get_db)):
    try:
        row = add_allowlist_entry(session, body.type, body.value, body.include_subdomains, body.reason, caller.name)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    _audit(session, caller, "allowlist.add", {"type": row.type, "value": row.value})
    session.commit()
    return {"id": row.id, "type": row.type, "value": row.value, "status": row.status}


@router.delete("/allowlist/{entry_id}", status_code=204)
def delete_allowlist(entry_id: int, caller: Caller = Depends(require("admin")), session: Session = Depends(get_db)):
    row = session.get(AllowlistEntry, entry_id)
    if row is None:
        raise HTTPException(404, "not found")
    _audit(session, caller, "allowlist.delete", {"type": row.type, "value": row.value})
    session.delete(row)
    session.commit()


def parse_upload(content: bytes, filename: str) -> tuple[list[Record], list[dict]]:
    text = content.decode("utf-8", errors="replace").strip()
    if text.startswith("{") or text.startswith("["):
        data = json.loads(text)
        if isinstance(data, dict) and data.get("type") == "bundle":
            return [], list(data.get("objects") or [])
        if isinstance(data, list):
            return [], data
        if isinstance(data, dict) and "id" in data:
            return [], [data]
        raise ValueError("JSON upload must be a STIX bundle or a list of STIX objects")
    records: list[Record] = []
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if lines and "," in lines[0] and "value" in lines[0].lower():
        for row in csv.DictReader(io.StringIO("\n".join(lines))):
            row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            if not row.get("value"):
                continue
            records.append(Record(type=row.get("type") or "", value=row["value"],
                                  labels=[x for x in row.get("labels", "").split("|") if x],
                                  malware=[x for x in row.get("malware", "").split("|") if x],
                                  confidence=int(row["confidence"]) if row.get("confidence", "").isdigit() else None,
                                  description=row.get("description") or None, tlp=row.get("tlp") or None))
    else:
        records = [Record(type="", value=ln.split()[0]) for ln in lines]
    for r in records:
        if not r.type:
            r.type = stix.detect_type(r.value) or ""
    return records, []


@router.post("/upload")
async def upload(file: UploadFile, source: str = "analyst-upload", caller: Caller = Depends(require("admin")),
                 session: Session = Depends(get_db)):
    limit = get_settings().upload_max_bytes
    content = await file.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(413, "file too large")
    try:
        records, objects = parse_upload(content, file.filename or "")
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    src = get_or_create_upload_source(session, source)
    stats = ingest.ingest_records(session, src, records) if records else ingest.IngestStats()
    if objects:
        s2 = ingest.ingest_stix(session, src, objects)
        for k in ("received", "stored", "rejected", "allowlisted", "events"):
            setattr(stats, k, getattr(stats, k) + getattr(s2, k))
    _audit(session, caller, "upload", {"filename": file.filename, "source": src.name} | stats.as_dict())
    session.commit()
    return stats.as_dict()
