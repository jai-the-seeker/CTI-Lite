"""Query and write logic shared by the REST API, the MCP server and the UI."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from . import ingest, scoring, stix
from .auth import Caller
from .models import AllowlistEntry, AuditLog, Event, Observable, Provenance, Relationship, Sighting, Source, StixObject
from .warninglist import Warninglist

SYNC_TYPES_ALWAYS = {"malware", "attack-pattern", "intrusion-set", "threat-actor", "campaign", "tool",
                     "vulnerability", "relationship", "identity", "course-of-action", "report"}


class NotFound(Exception):
    pass


def _visible(caller: Caller):
    return StixObject.tlp.in_(caller.allowed_tlps)


def latest_seq(session: Session) -> int:
    return session.scalar(select(func.max(Event.seq))) or 0


def _sources_for(session: Session, object_ids: list[str]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    if not object_ids:
        return out
    rows = session.execute(
        select(Provenance.object_id, Source.name, Provenance.first_seen, Provenance.last_seen)
        .join(Source, Source.id == Provenance.source_id).where(Provenance.object_id.in_(object_ids))
    ).all()
    for oid, name, fs, ls in rows:
        out.setdefault(oid, []).append({"name": name, "first_seen": stix.ts(fs), "last_seen": stix.ts(ls)})
    return out


def _related(session: Session, caller: Caller, object_ids: list[str]) -> dict[str, dict[str, list[str]]]:
    """Malware and ATT&CK techniques linked to each indicator (one hop, plus malware -> uses -> technique)."""
    out: dict[str, dict[str, list[str]]] = {oid: {"malware": [], "attack_patterns": []} for oid in object_ids}
    if not object_ids:
        return out
    rows = session.execute(
        select(Relationship.source_ref, StixObject.type, StixObject.name, StixObject.data)
        .join(StixObject, StixObject.id == Relationship.target_ref)
        .where(Relationship.source_ref.in_(object_ids), Relationship.relationship_type == "indicates", _visible(caller))
    ).all()
    for src, typ, name, data in rows:
        if typ == "malware":
            out[src]["malware"].append(name)
        elif typ == "attack-pattern":
            out[src]["attack_patterns"].append(_attack_id(data) or name)
    return out


def _attack_id(data: dict | None) -> str | None:
    for ref in (data or {}).get("external_references", []) or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def lookup(session: Session, caller: Caller, items: list[dict]) -> list[dict]:
    """Batch lookup. items: [{"value": "...", "type": optional}]."""
    parsed: list[tuple[dict, str | None, str | None, str | None]] = []
    for it in items:
        raw = str(it.get("value", ""))
        t = stix.canonical_type(it.get("type")) or stix.detect_type(raw)
        norm, err = None, None
        if t is None:
            err = "could not tell the type"
        else:
            try:
                norm = stix.canonicalize(t, raw)
            except ValueError as exc:
                err = str(exc)
        parsed.append((it, t, norm, err))
    keys = [(t, n) for _, t, n, _ in parsed if n]
    found: dict[tuple[str, str], StixObject] = {}
    if keys:
        rows = session.execute(
            select(Observable.type, Observable.value_norm, StixObject)
            .join(StixObject, StixObject.id == Observable.object_id)
            .where(or_(*[and_(Observable.type == t, Observable.value_norm == n) for t, n in keys]), _visible(caller))
        ).all()
        found = {(t, n): obj for t, n, obj in rows}
    ids = [o.id for o in found.values()]
    srcs = _sources_for(session, ids)
    rel = _related(session, caller, ids)
    wl = Warninglist.load(session)
    results = []
    for it, t, norm, err in parsed:
        base = {"value": it.get("value"), "type": t, "normalized": norm}
        if err:
            results.append(base | {"verdict": "invalid", "error": err})
            continue
        obj = found.get((t, norm))
        if obj is None:
            allow = wl.match(t, norm) if t != "cve" else None
            results.append(base | {"verdict": "allowlisted" if allow else "unknown", "score": 0,
                                   **({"allowlist_reason": allow} if allow else {})})
            continue
        entry = base | {
            "id": obj.id, "object_type": obj.type, "verdict": scoring.verdict(obj.score, obj.status) if obj.type == "indicator" else "known",
            "score": obj.score, "status": obj.status, "tlp": obj.tlp, "labels": (obj.data or {}).get("labels", []),
            "sources": [s["name"] for s in srcs.get(obj.id, [])],
            "first_seen": min((s["first_seen"] for s in srcs.get(obj.id, [])), default=None),
            "last_seen": max((s["last_seen"] for s in srcs.get(obj.id, [])), default=None),
            "valid_until": stix.ts(obj.valid_until),
        }
        if obj.type == "indicator":
            entry["related"] = rel.get(obj.id, {})
        if obj.type == "vulnerability":
            entry["details"] = (obj.data or {}).get("x_cti_lite_details", {})
            entry["description"] = (obj.data or {}).get("description")
        results.append(entry)
    return results


def _sync_filter(obj: StixObject, caller: Caller, min_score: int) -> str | None:
    """Return None if the object should be sent as an upsert, else the reason to send a removal."""
    if obj.tlp not in caller.allowed_tlps:
        return "not visible"
    if obj.status == "revoked":
        return "revoked"
    if obj.type == "indicator" and obj.score is not None:
        if obj.status != "active":
            return obj.status
        if obj.score < min_score:
            return "below min_score"
    return None


def sync_changes(session: Session, caller: Caller, cursor: int, min_score: int, limit: int) -> dict:
    events = session.scalars(select(Event).where(Event.seq > cursor).order_by(Event.seq).limit(limit + 1)).all()
    has_more = len(events) > limit
    events = events[:limit]
    latest: dict[str, Event] = {}
    for ev in events:
        latest[ev.object_id] = ev  # keep the newest event per object in this page
    objs = {o.id: o for o in session.scalars(select(StixObject).where(StixObject.id.in_(list(latest)))).all()} if latest else {}
    changes = []
    for oid, ev in sorted(latest.items(), key=lambda kv: kv[1].seq):
        obj = objs.get(oid)
        if obj is None:
            changes.append({"seq": ev.seq, "action": "remove", "id": oid, "reason": "deleted"})
            continue
        why = _sync_filter(obj, caller, min_score)
        if why == "not visible":
            continue
        if why or ev.action == "remove":
            changes.append({"seq": ev.seq, "action": "remove", "id": oid, "reason": why or ev.reason})
        else:
            changes.append({"seq": ev.seq, "action": "upsert", "object": obj.data})
    next_cursor = events[-1].seq if events else cursor
    return {"cursor": cursor, "next_cursor": next_cursor, "has_more": has_more, "changes": changes}


def snapshot_query(caller: Caller, min_score: int):
    return (select(StixObject.data).where(
        _visible(caller), StixObject.status != "revoked",
        or_(and_(StixObject.type == "indicator", StixObject.status == "active",
                 or_(StixObject.score.is_(None), StixObject.score >= min_score)),
            StixObject.type.in_(SYNC_TYPES_ALWAYS))
    ).order_by(StixObject.id))


def snapshot_stream(session: Session, caller: Caller, min_score: int, cursor: int) -> Iterator[bytes]:
    import json

    yield (f'{{"type":"bundle","id":"bundle--{stix.det_id("bundle", str(cursor)).split("--")[1]}",'
           f'"x_cti_lite_cursor":{cursor},"objects":[').encode()
    first = True
    for (data,) in session.execute(snapshot_query(caller, min_score).execution_options(yield_per=1000)):
        yield (b"" if first else b",") + json.dumps(data, separators=(",", ":")).encode()
        first = False
    yield b"]}"


def get_entity(session: Session, caller: Caller, object_id: str, depth: int = 1) -> dict:
    obj = session.scalars(select(StixObject).where(StixObject.id == object_id, _visible(caller))).first()
    if obj is None:
        raise NotFound(object_id)
    result = {"object": obj.data, "score": obj.score, "status": obj.status, "relationships": [], "neighbours": []}
    if depth <= 0:
        return result
    rels = session.scalars(select(Relationship).where(
        or_(Relationship.source_ref == object_id, Relationship.target_ref == object_id)).limit(500)).all()
    other_ids = {r.target_ref if r.source_ref == object_id else r.source_ref for r in rels}
    neighbours = {o.id: o for o in session.scalars(select(StixObject).where(
        StixObject.id.in_(other_ids), _visible(caller))).all()} if other_ids else {}
    for r in rels:
        other = r.target_ref if r.source_ref == object_id else r.source_ref
        if other not in neighbours:
            continue
        result["relationships"].append({"id": r.id, "source_ref": r.source_ref, "relationship_type": r.relationship_type,
                                        "target_ref": r.target_ref})
    result["neighbours"] = [{"id": o.id, "type": o.type, "name": o.name, "score": o.score} for o in neighbours.values()]
    result["sources"] = _sources_for(session, [object_id]).get(object_id, [])
    return result


def search(session: Session, caller: Caller, q: str, obj_type: str | None = None, limit: int = 50) -> list[dict]:
    q = q.strip()
    if not q:
        return []
    like = f"%{q.lower()}%"
    stmt = select(StixObject).where(_visible(caller), StixObject.type != "relationship",
                                    func.lower(StixObject.name).like(like))
    if obj_type:
        stmt = stmt.where(StixObject.type == obj_type)
    stmt = stmt.order_by(func.similarity(func.lower(StixObject.name), q.lower()).desc(), StixObject.score.desc().nulls_last())
    rows = session.scalars(stmt.limit(min(limit, 200))).all()
    return [{"id": o.id, "type": o.type, "name": o.name, "score": o.score, "status": o.status,
             "verdict": scoring.verdict(o.score, o.status) if o.type == "indicator" else None, "tlp": o.tlp} for o in rows]


def recent_indicators(session: Session, caller: Caller, since: datetime | None, obs_type: str | None,
                      min_score: int, limit: int = 50) -> list[dict]:
    stmt = select(StixObject).where(_visible(caller), StixObject.type == "indicator", StixObject.status == "active",
                                    StixObject.score >= min_score)
    if since:
        stmt = stmt.where(StixObject.created_at >= since)
    if obs_type:
        stmt = stmt.where(StixObject.observable_type == stix.canonical_type(obs_type))
    rows = session.scalars(stmt.order_by(StixObject.created_at.desc()).limit(min(limit, 200))).all()
    rel = _related(session, caller, [o.id for o in rows])
    return [{"id": o.id, "value": o.name, "type": o.observable_type, "score": o.score,
             "verdict": scoring.verdict(o.score, o.status), "tlp": o.tlp, "added": stix.ts(o.created_at),
             "related": rel.get(o.id, {})} for o in rows]


def actor_profile(session: Session, caller: Caller, name: str, max_items: int = 50) -> dict:
    n = name.strip()
    actor = session.scalars(select(StixObject).where(
        _visible(caller), StixObject.type.in_(["intrusion-set", "threat-actor"]),
        or_(func.lower(StixObject.name) == n.lower(), StixObject.data["aliases"].contains([n]))).limit(1)).first()
    if actor is None:
        raise NotFound(name)
    rels = session.execute(select(Relationship.relationship_type, StixObject)
                           .join(StixObject, StixObject.id == Relationship.target_ref)
                           .where(Relationship.source_ref == actor.id, _visible(caller))).all()
    software = sorted({o.name for t, o in rels if o.type in ("malware", "tool") and o.name})
    techniques = sorted({f"{_attack_id(o.data) or ''} {o.name}".strip() for t, o in rels if o.type == "attack-pattern"})
    indicators = []
    malware_ids = [o.id for t, o in rels if o.type == "malware"]
    if malware_ids:
        ind_rows = session.scalars(
            select(StixObject).join(Relationship, Relationship.source_ref == StixObject.id)
            .where(Relationship.target_ref.in_(malware_ids), StixObject.type == "indicator", StixObject.status == "active",
                   _visible(caller)).order_by(StixObject.score.desc()).limit(max_items)).all()
        indicators = [{"value": o.name, "type": o.observable_type, "score": o.score} for o in ind_rows]
    d = actor.data or {}
    return {"id": actor.id, "name": actor.name, "aliases": d.get("aliases", []), "description": (d.get("description") or "")[:1500],
            "attack_id": _attack_id(d), "software": software[:max_items], "techniques": techniques[:max_items],
            "recent_indicators": indicators}


def record_sighting(session: Session, caller: Caller, *, object_id: str | None = None, value: str | None = None,
                    obs_type: str | None = None, verdict: str = "seen", count: int = 1, alert_ref: str | None = None,
                    seen_at: datetime | None = None) -> dict:
    if verdict not in ("true_positive", "false_positive", "seen"):
        raise ValueError("verdict must be true_positive, false_positive or seen")
    if object_id is None:
        if not value:
            raise ValueError("give object_id or value")
        t = stix.canonical_type(obs_type) or stix.detect_type(value)
        if t is None:
            raise ValueError("could not tell the type of value")
        norm = stix.canonicalize(t, value)
        obs = session.scalars(select(Observable).where(Observable.type == t, Observable.value_norm == norm)).first()
        if obs is None:
            raise NotFound(value)
        object_id = obs.object_id
    obj = session.scalars(select(StixObject).where(StixObject.id == object_id, _visible(caller))).first()
    if obj is None:
        raise NotFound(object_id)
    when = seen_at or stix.now_utc()
    session.add(Sighting(object_id=obj.id, api_key_id=caller.key_id, verdict=verdict, count=max(1, count),
                         seen_at=when, alert_ref=alert_ref))
    session.add(AuditLog(api_key_id=caller.key_id, actor=caller.name, action="sighting",
                         detail={"object_id": obj.id, "verdict": verdict, "alert_ref": alert_ref}))
    if verdict == "false_positive" and obj.observable_type and obj.name:
        t = obj.observable_type
        existing = session.scalars(select(AllowlistEntry).where(AllowlistEntry.type == t, AllowlistEntry.value == obj.name)).first()
        if existing is None:
            session.add(AllowlistEntry(type=t, value=obj.name, status="pending", origin=f"false positive from {caller.name}",
                                       reason=f"reported false positive{f' in {alert_ref}' if alert_ref else ''}"))
    session.flush()
    if obj.type == "indicator":
        ingest.rescore(session, obj, Warninglist.load(session), reason=f"sighting {verdict}")
    session.commit()
    return {"object_id": obj.id, "verdict": verdict, "score": obj.score, "status": obj.status}


def health(session: Session) -> dict:
    counts = dict(session.execute(select(StixObject.type, func.count()).group_by(StixObject.type)).all())
    active = session.scalar(select(func.count()).select_from(StixObject).where(
        StixObject.type == "indicator", StixObject.status == "active")) or 0
    sources = session.scalars(select(Source).order_by(Source.name)).all()
    return {
        "status": "ok", "latest_seq": latest_seq(session), "active_indicators": active, "objects": counts,
        "sources": [{"name": s.name, "kind": s.kind, "enabled": s.enabled, "last_success_at": stix.ts(s.last_success_at),
                     "last_error": s.last_error, "items_last_run": s.items_last_run} for s in sources],
    }
