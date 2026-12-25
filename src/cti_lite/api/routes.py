"""REST API for LogManthan: sync, lookup, objects, search, sightings."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import services
from ..auth import Caller, require
from ..config import get_settings
from ..db import get_db

router = APIRouter(prefix="/v1")


class LookupItem(BaseModel):
    value: str = Field(max_length=4096)
    type: str | None = Field(default=None, description="ipv4, ipv6, domain, url, md5, sha1, sha256, email, cve; detected when empty")


class LookupRequest(BaseModel):
    observables: list[LookupItem]


class SightingRequest(BaseModel):
    object_id: str | None = None
    value: str | None = None
    type: str | None = None
    verdict: str = Field(default="seen", pattern="^(true_positive|false_positive|seen)$")
    count: int = Field(default=1, ge=1, le=1_000_000)
    alert_ref: str | None = Field(default=None, max_length=500)
    seen_at: datetime | None = None


@router.get("/health")
def health(caller: Caller = Depends(require("sync:read")), session: Session = Depends(get_db)):
    h = services.health(session)
    return {"status": h["status"], "latest_seq": h["latest_seq"], "active_indicators": h["active_indicators"]}


@router.get("/sync/snapshot")
def sync_snapshot(min_score: int = Query(25, ge=0, le=100), caller: Caller = Depends(require("sync:read")),
                  session: Session = Depends(get_db)):
    cursor = services.latest_seq(session)
    return StreamingResponse(services.snapshot_stream(session, caller, min_score, cursor),
                             media_type="application/json", headers={"X-CTI-Lite-Cursor": str(cursor)})


@router.get("/sync/changes")
def sync_changes(cursor: int = Query(0, ge=0), min_score: int = Query(25, ge=0, le=100),
                 limit: int = Query(5000, ge=1), caller: Caller = Depends(require("sync:read")),
                 session: Session = Depends(get_db)):
    limit = min(limit, get_settings().max_sync_page)
    return services.sync_changes(session, caller, cursor, min_score, limit)


@router.post("/lookup")
def lookup(body: LookupRequest, caller: Caller = Depends(require("lookup:read")), session: Session = Depends(get_db)):
    if len(body.observables) > get_settings().max_lookup_batch:
        raise HTTPException(413, f"at most {get_settings().max_lookup_batch} observables per call")
    return {"results": services.lookup(session, caller, [o.model_dump() for o in body.observables])}


@router.get("/objects/{object_id}")
def get_object(object_id: str, depth: int = Query(1, ge=0, le=1), caller: Caller = Depends(require("lookup:read")),
               session: Session = Depends(get_db)):
    try:
        return services.get_entity(session, caller, object_id, depth)
    except services.NotFound:
        raise HTTPException(404, "not found")


@router.get("/search")
def search(q: str = Query(..., min_length=2, max_length=200), type: str | None = None,
           limit: int = Query(50, ge=1, le=200), caller: Caller = Depends(require("lookup:read")),
           session: Session = Depends(get_db)):
    return {"results": services.search(session, caller, q, type, limit)}


@router.post("/sightings", status_code=201)
def sightings(body: SightingRequest, caller: Caller = Depends(require("sightings:write")),
              session: Session = Depends(get_db)):
    try:
        return services.record_sighting(session, caller, object_id=body.object_id, value=body.value, obs_type=body.type,
                                        verdict=body.verdict, count=body.count, alert_ref=body.alert_ref,
                                        seen_at=body.seen_at)
    except services.NotFound:
        raise HTTPException(404, "indicator not found")
    except ValueError as exc:
        raise HTTPException(422, str(exc))
