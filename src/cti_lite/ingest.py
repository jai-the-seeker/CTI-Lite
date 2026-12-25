"""Shared pipeline: normalize, filter, merge, score, store, emit events."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from . import scoring, stix
from .models import Event, Observable, Provenance, Relationship, Sighting, Source, StixObject
from .records import Record
from .warninglist import Warninglist

log = logging.getLogger(__name__)

SCORE_EVENT_DELTA = 5
FP_WINDOW = timedelta(days=30)


@dataclass
class IngestStats:
    received: int = 0
    stored: int = 0
    rejected: int = 0
    allowlisted: int = 0
    events: int = 0
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"received": self.received, "stored": self.stored, "rejected": self.rejected,
                "allowlisted": self.allowlisted, "events": self.events}


def emit(session: Session, object_id: str, action: str, reason: str | None = None) -> None:
    session.add(Event(object_id=object_id, action=action, reason=reason))


def source_identity(source: Source) -> dict:
    return {
        "type": "identity", "spec_version": "2.1", "id": source.identity_id or stix.det_id("identity", source.name),
        "created": stix.ts(source.created_at or stix.now_utc()), "modified": stix.ts(source.created_at or stix.now_utc()),
        "name": source.name, "identity_class": "organization",
    }


def ensure_source_identity(session: Session, source: Source) -> str:
    if not source.identity_id:
        source.identity_id = stix.det_id("identity", source.name)
    if session.get(StixObject, source.identity_id) is None:
        ident = source_identity(source)
        session.add(StixObject(id=ident["id"], type="identity", name=source.name, tlp="clear", data=ident,
                               stix_modified=stix.parse_ts(ident["modified"])))
    return source.identity_id


def _upsert_plain(session: Session, obj: dict, tlp: str, name: str | None = None) -> tuple[StixObject, bool]:
    """Insert a non-indicator object or update it when the incoming copy is newer. Returns (row, changed)."""
    row = session.get(StixObject, obj["id"])
    modified = stix.parse_ts(obj.get("modified"))
    if row is None:
        row = StixObject(id=obj["id"], type=obj["type"], name=name or obj.get("name") or obj.get("value"),
                         tlp=tlp, data=obj, stix_modified=modified, status="revoked" if obj.get("revoked") else "active")
        session.add(row)
        return row, True
    if modified and (row.stix_modified is None or modified > row.stix_modified):
        row.data = obj
        row.stix_modified = modified
        row.name = name or obj.get("name") or obj.get("value") or row.name
        row.tlp = tlp
        row.status = "revoked" if obj.get("revoked") else row.status
        return row, True
    return row, False


def _add_relationship(session: Session, source_ref: str, rel_type: str, target_ref: str, created_by: str | None,
                      tlp: str, when: datetime) -> bool:
    rid = stix.det_id("relationship", f"{source_ref}|{rel_type}|{target_ref}")
    if session.get(Relationship, rid) is not None:
        return False
    rel = {"type": "relationship", "spec_version": "2.1", "id": rid, "created": stix.ts(when), "modified": stix.ts(when),
           "relationship_type": rel_type, "source_ref": source_ref, "target_ref": target_ref,
           "object_marking_refs": [stix.marking_for(tlp)]}
    if created_by:
        rel["created_by_ref"] = created_by
    session.add(StixObject(id=rid, type="relationship", tlp=tlp, data=rel, stix_modified=when))
    session.add(Relationship(id=rid, source_ref=source_ref, relationship_type=rel_type, target_ref=target_ref))
    emit(session, rid, "upsert", "new relationship")
    return True


def find_malware(session: Session, name: str) -> StixObject | None:
    n = name.strip().lower()
    row = session.scalars(select(StixObject).where(StixObject.type == "malware", func.lower(StixObject.name) == n).limit(1)).first()
    if row:
        return row
    return session.scalars(
        select(StixObject).where(
            StixObject.type == "malware",
            StixObject.data["x_mitre_aliases"].contains([name.strip()]) | StixObject.data["aliases"].contains([name.strip()]),
        ).limit(1)
    ).first()


def ensure_malware(session: Session, name: str, created_by: str | None, when: datetime) -> str:
    row = find_malware(session, name)
    if row:
        return row.id
    mid = stix.det_id("malware", name.strip().lower())
    if session.get(StixObject, mid) is None:
        obj = {"type": "malware", "spec_version": "2.1", "id": mid, "created": stix.ts(when), "modified": stix.ts(when),
               "name": name.strip(), "is_family": True, "object_marking_refs": [stix.marking_for("clear")]}
        if created_by:
            obj["created_by_ref"] = created_by
        session.add(StixObject(id=mid, type="malware", name=name.strip(), tlp="clear", data=obj, stix_modified=when))
        session.flush()
        emit(session, mid, "upsert", "new malware")
    return mid


def find_attack_pattern(session: Session, technique_id: str) -> str | None:
    tid = technique_id.strip().upper()
    row = session.scalars(
        select(StixObject.id).where(
            StixObject.type == "attack-pattern",
            StixObject.data["external_references"].contains([{"external_id": tid}]),
        ).limit(1)
    ).first()
    return row


def rescore(session: Session, indicator: StixObject, wl: Warninglist | None = None, now: datetime | None = None,
            reason: str = "score changed") -> bool:
    """Recompute score and status; emit an event when it matters. Returns True if an event was emitted."""
    now = now or stix.now_utc()
    rows = session.execute(
        select(Provenance, Source).join(Source, Source.id == Provenance.source_id).where(Provenance.object_id == indicator.id)
    ).all()
    reports = [scoring.SourceReport(src.reliability, prov.confidence, prov.last_seen) for prov, src in rows]
    last_tp = session.scalar(select(func.max(Sighting.seen_at)).where(
        Sighting.object_id == indicator.id, Sighting.verdict.in_(["true_positive", "seen"])))
    last_fp = session.scalar(select(func.max(Sighting.seen_at)).where(
        Sighting.object_id == indicator.id, Sighting.verdict == "false_positive"))
    fp_active = bool(last_fp and now - last_fp <= FP_WINDOW and (last_tp is None or last_fp >= last_tp))
    allow_reason = None
    if wl is not None and indicator.observable_type:
        value = indicator.name or ""
        try:
            allow_reason = wl.match(indicator.observable_type, value)
        except ValueError:
            allow_reason = None
    half_life_override = (indicator.data or {}).get("x_cti_lite_half_life_days")
    res = scoring.compute(indicator.observable_type, reports, now, last_true_positive=last_tp,
                          false_positive_active=fp_active, allowlisted=allow_reason is not None,
                          half_life_override=half_life_override)
    old_score, old_status = indicator.score, indicator.status
    if indicator.status == "revoked":
        return False
    indicator.score = res.score
    indicator.status = res.status
    indicator.valid_until = res.valid_until
    data = dict(indicator.data)
    data["x_cti_lite_score"] = res.score
    data["x_cti_lite_status"] = res.status
    data["x_cti_lite_verdict"] = scoring.verdict(res.score, res.status)
    if res.valid_until:
        data["valid_until"] = stix.ts(res.valid_until)
    else:
        data.pop("valid_until", None)
    if allow_reason:
        data["x_cti_lite_allowlist_reason"] = allow_reason
    indicator.data = data
    if old_score is None:
        emit(session, indicator.id, "upsert" if res.status == "active" else "remove", "new indicator" if res.status == "active" else res.status)
        return True
    if res.status != old_status:
        emit(session, indicator.id, "upsert" if res.status == "active" else "remove", res.status if res.status != "active" else "reactivated")
        return True
    if res.status == "active" and abs((old_score or 0) - res.score) >= SCORE_EVENT_DELTA:
        emit(session, indicator.id, "upsert", reason)
        return True
    return False


def _touch_provenance(session: Session, object_id: str, source: Source, first_seen: datetime, last_seen: datetime,
                      confidence: int) -> None:
    stmt = pg_insert(Provenance).values(object_id=object_id, source_id=source.id, first_seen=first_seen,
                                        last_seen=last_seen, confidence=confidence)
    stmt = stmt.on_conflict_do_update(
        index_elements=[Provenance.object_id, Provenance.source_id],
        set_={
            "first_seen": func.least(Provenance.first_seen, stmt.excluded.first_seen),
            "last_seen": func.greatest(Provenance.last_seen, stmt.excluded.last_seen),
            "confidence": func.greatest(Provenance.confidence, stmt.excluded.confidence),
        },
    )
    session.execute(stmt)


def ingest_record(session: Session, source: Source, rec: Record, wl: Warninglist, stats: IngestStats,
                  now: datetime) -> None:
    t = stix.canonical_type(rec.type) or stix.detect_type(rec.value)
    if t is None:
        stats.rejected += 1
        return
    try:
        value = stix.canonicalize(t, rec.value)
    except ValueError:
        stats.rejected += 1
        return
    identity = source.identity_id
    tlp = stix.normalize_tlp(rec.tlp or source.default_tlp)
    first_seen = rec.first_seen or rec.last_seen or now
    last_seen = rec.last_seen or rec.first_seen or now
    if last_seen < first_seen:
        last_seen = first_seen
    confidence = rec.confidence if rec.confidence is not None else source.default_confidence
    refs = [{"source_name": source.name, "url": u} for u in rec.references if isinstance(u, str) and u.startswith("http")]

    if t == "cve":
        vid = stix.det_id("vulnerability", value)
        obj = {"type": "vulnerability", "spec_version": "2.1", "id": vid, "created": stix.ts(first_seen),
               "modified": stix.ts(now), "name": value,
               "external_references": [{"source_name": "cve", "external_id": value}] + refs,
               "labels": sorted(set(rec.labels)), "object_marking_refs": [stix.marking_for(tlp)]}
        if rec.description:
            obj["description"] = rec.description
        if rec.extra:
            obj["x_cti_lite_details"] = rec.extra
        existing = session.get(StixObject, vid)
        if existing is None:
            session.add(StixObject(id=vid, type="vulnerability", name=value, tlp=tlp, data=obj, stix_modified=now,
                                   observable_type="cve"))
            session.flush()
            emit(session, vid, "upsert", "new vulnerability")
            stats.events += 1
        else:
            old = {k: v for k, v in (existing.data or {}).items() if k not in ("modified", "created")}
            new = {k: v for k, v in obj.items() if k not in ("modified", "created")}
            if old != new:
                obj["created"] = (existing.data or {}).get("created", obj["created"])
                existing.data, existing.stix_modified = obj, now
                emit(session, vid, "upsert", "vulnerability updated")
                stats.events += 1
        session.execute(pg_insert(Observable).values(type="cve", value_norm=value, object_id=vid).on_conflict_do_nothing())
        _touch_provenance(session, vid, source, first_seen, last_seen, confidence)
        stats.stored += 1
        return

    sco = stix.sco_object(t, value)
    if session.get(StixObject, sco["id"]) is None:
        session.add(StixObject(id=sco["id"], type=sco["type"], name=value, tlp=tlp, data=sco, observable_type=t))
    pattern = stix.pattern_for(t, value)
    ind_id = stix.det_id("indicator", pattern)
    ind = session.get(StixObject, ind_id)
    if ind is None:
        data = {"type": "indicator", "spec_version": "2.1", "id": ind_id, "created": stix.ts(first_seen),
                "modified": stix.ts(now), "name": value, "pattern": pattern, "pattern_type": "stix",
                "valid_from": stix.ts(first_seen), "labels": sorted(set(rec.labels)), "created_by_ref": identity,
                "object_marking_refs": [stix.marking_for(tlp)], "x_cti_lite_observable_type": t}
        if rec.description:
            data["description"] = rec.description
        if refs:
            data["external_references"] = refs
        ind = StixObject(id=ind_id, type="indicator", name=value, tlp=tlp, data=data, stix_modified=now,
                         observable_type=t)
        session.add(ind)
        session.flush()
    else:
        data = dict(ind.data)
        labels = sorted(set(data.get("labels", [])) | set(rec.labels))
        ext = data.get("external_references", [])
        known = {(e.get("source_name"), e.get("url")) for e in ext}
        ext = ext + [r for r in refs if (r["source_name"], r["url"]) not in known]
        if labels != data.get("labels") or ext != data.get("external_references", []):
            data["labels"] = labels
            if ext:
                data["external_references"] = ext
            data["modified"] = stix.ts(now)
            ind.data = data
            ind.stix_modified = now
        # When sources disagree on TLP, keep the strictest marking.
        if stix.tlp_rank(tlp) > stix.tlp_rank(ind.tlp):
            ind.tlp = tlp
            d = dict(ind.data)
            d["object_marking_refs"] = [stix.marking_for(tlp)]
            ind.data = d
    session.execute(pg_insert(Observable).values(type=t, value_norm=value, object_id=ind_id, sco_id=sco["id"])
                    .on_conflict_do_nothing())
    _touch_provenance(session, ind_id, source, first_seen, last_seen, confidence)
    _add_relationship(session, ind_id, "based-on", sco["id"], identity, tlp, now)
    for m in rec.malware:
        if m and m.strip():
            mid = ensure_malware(session, m, identity, now)
            _add_relationship(session, ind_id, "indicates", mid, identity, tlp, now)
    for tid in rec.attack_ids:
        apid = find_attack_pattern(session, tid)
        if apid:
            _add_relationship(session, ind_id, "indicates", apid, identity, tlp, now)
    session.flush()
    if rescore(session, ind, wl, now, reason="new report"):
        stats.events += 1
    if ind.status == "allowlisted":
        stats.allowlisted += 1
    stats.stored += 1


def ingest_records(session: Session, source: Source, records: list[Record], batch: int = 500) -> IngestStats:
    stats = IngestStats(received=len(records))
    ensure_source_identity(session, source)
    wl = Warninglist.load(session)
    now = stix.now_utc()
    for i, rec in enumerate(records, 1):
        try:
            with session.begin_nested():
                ingest_record(session, source, rec, wl, stats, now)
        except Exception as exc:  # one bad record never stops a feed
            stats.rejected += 1
            if len(stats.errors) < 20:
                stats.errors.append(f"{rec.type}:{rec.value[:80]}: {exc}")
            log.debug("record failed", exc_info=True)
        if i % batch == 0:
            session.flush()
    return stats


ALLOWED_STIX_TYPES = {
    "attack-pattern", "campaign", "course-of-action", "grouping", "identity", "indicator", "infrastructure",
    "intrusion-set", "location", "malware", "malware-analysis", "note", "observed-data", "opinion", "report",
    "threat-actor", "tool", "vulnerability", "relationship", "sighting", "marking-definition",
    "ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "email-addr", "autonomous-system",
    "x-mitre-tactic", "x-mitre-matrix", "x-mitre-collection", "x-mitre-data-source", "x-mitre-data-component",
}


def _object_tlp(obj: dict, default: str) -> str:
    worst = None
    for ref in obj.get("object_marking_refs", []) or []:
        t = stix.MARKING_TO_TLP.get(ref)
        if t and (worst is None or stix.tlp_rank(t) > stix.tlp_rank(worst)):
            worst = t
    return worst or stix.normalize_tlp(default)


def ingest_stix(session: Session, source: Source, objects: list[dict]) -> IngestStats:
    """Store STIX 2.x objects (ATT&CK, TAXII feeds, uploads). Simple indicators get indexed and scored."""
    stats = IngestStats(received=len(objects))
    ensure_source_identity(session, source)
    wl = Warninglist.load(session)
    now = stix.now_utc()
    for obj in objects:
        try:
            with session.begin_nested():
                if not isinstance(obj, dict) or "id" not in obj or "type" not in obj:
                    stats.rejected += 1
                    continue
                if obj["type"] not in ALLOWED_STIX_TYPES or "--" not in obj["id"]:
                    stats.rejected += 1
                    continue
                if obj["id"].split("--", 1)[0] != obj["type"]:
                    stats.rejected += 1
                    continue
                obj = dict(obj)
                obj.setdefault("spec_version", "2.1")
                tlp = _object_tlp(obj, source.default_tlp)
                if obj["type"] == "indicator":
                    _ingest_stix_indicator(session, source, obj, tlp, wl, stats, now)
                    continue
                row, changed = _upsert_plain(session, obj, tlp)
                if changed:
                    session.flush()
                    emit(session, row.id, "remove" if obj.get("revoked") else "upsert", obj["type"])
                    stats.events += 1
                if obj["type"] == "relationship" and session.get(Relationship, obj["id"]) is None:
                    session.add(Relationship(id=obj["id"], source_ref=obj.get("source_ref", ""),
                                             relationship_type=obj.get("relationship_type", "related-to"),
                                             target_ref=obj.get("target_ref", "")))
                stats.stored += 1
        except Exception as exc:
            stats.rejected += 1
            if len(stats.errors) < 20:
                stats.errors.append(f"{obj.get('id') if isinstance(obj, dict) else '?'}: {exc}")
    return stats


def _ingest_stix_indicator(session: Session, source: Source, obj: dict, tlp: str, wl: Warninglist,
                           stats: IngestStats, now: datetime) -> None:
    parsed = stix.parse_simple_pattern(obj.get("pattern", "")) if obj.get("pattern_type", "stix") == "stix" else None
    if parsed:
        # Re-key simple indicators to our deterministic id so feeds merge on the same value.
        t, value = parsed
        rec = Record(type=t, value=value, labels=list(obj.get("labels", []) or obj.get("indicator_types", []) or []),
                     confidence=obj.get("confidence"), first_seen=stix.parse_ts(obj.get("valid_from") or obj.get("created")),
                     last_seen=stix.parse_ts(obj.get("modified")), description=obj.get("description"),
                     references=[r.get("url") for r in obj.get("external_references", []) if r.get("url")], tlp=tlp)
        if obj.get("revoked"):
            return
        ingest_record(session, source, rec, wl, stats, now)
        return
    # Complex pattern: keep it as context, not indexed for lookups and not scored.
    row, changed = _upsert_plain(session, obj, tlp)
    if changed:
        session.flush()
        emit(session, row.id, "upsert", "indicator (complex pattern)")
        stats.events += 1
    stats.stored += 1


def decay_all(session: Session, batch: int = 1000) -> dict:
    """Nightly job: recompute every active or expired indicator so scores fade with age."""
    wl = Warninglist.load(session)
    now = stix.now_utc()
    changed = 0
    seen = 0
    last_id = ""
    while True:
        rows = session.scalars(
            select(StixObject).where(StixObject.type == "indicator", StixObject.score.is_not(None),
                                     StixObject.status.in_(["active", "allowlisted", "expired"]), StixObject.id > last_id)
            .order_by(StixObject.id).limit(batch)
        ).all()
        if not rows:
            break
        for ind in rows:
            seen += 1
            if rescore(session, ind, wl, now, reason="decay"):
                changed += 1
        last_id = rows[-1].id
        session.commit()
    return {"indicators": seen, "events": changed}
