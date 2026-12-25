from datetime import timedelta

from sqlalchemy import func, select

from conftest import fixture_json
from cti_lite import ingest, jobqueue
from cti_lite.models import Event, Job, Observable, Relationship, StixObject
from cti_lite.records import Record
from cti_lite.stix import now_utc


def test_records_become_indicators_with_relationships(db, make_source):
    src = make_source()
    now = now_utc()
    stats = ingest.ingest_records(db, src, [
        Record("ipv4", "203.0.113.10:443", labels=["botnet_cc"], malware=["Dridex"], confidence=80, first_seen=now),
        Record("domain", "Bad-C2.Example", first_seen=now),
        Record("domain", "not valid!", first_seen=now),
        Record("ipv4", "192.168.1.1", first_seen=now),
    ])
    db.commit()
    assert stats.stored == 3 and stats.rejected == 1 and stats.allowlisted == 1
    obs = db.scalars(select(Observable).where(Observable.value_norm == "203.0.113.10")).one()
    ind = db.get(StixObject, obs.object_id)
    assert ind.type == "indicator" and ind.score == round(0.6 * 80 + 0.4 * 80) and ind.status == "active"
    assert ind.data["pattern"] == "[ipv4-addr:value = '203.0.113.10']"
    rels = db.scalars(select(Relationship).where(Relationship.source_ref == ind.id)).all()
    assert {r.relationship_type for r in rels} == {"based-on", "indicates"}
    private = db.scalars(select(StixObject).where(StixObject.name == "192.168.1.1", StixObject.type == "indicator")).one()
    assert private.status == "allowlisted" and private.score <= 10


def test_second_source_corroborates_and_emits_event(db, make_source):
    a, b = make_source("a", reliability="C", confidence=50), make_source("b", reliability="C", confidence=50)
    ingest.ingest_records(db, a, [Record("domain", "shared.example")])
    db.commit()
    ind = db.scalars(select(StixObject).where(StixObject.type == "indicator")).one()
    assert ind.score == 56
    before = db.scalar(select(func.count()).select_from(Event))
    ingest.ingest_records(db, b, [Record("domain", "shared.example")])
    db.commit()
    db.refresh(ind)
    assert ind.score == 66
    assert db.scalar(select(func.count()).select_from(Event)) == before + 1
    # same source again changes nothing
    ingest.ingest_records(db, b, [Record("domain", "shared.example")])
    db.commit()
    assert db.scalar(select(func.count()).select_from(Event)) == before + 1


def test_attack_bundle_and_malware_linking(db, make_source):
    attack_src = make_source("attack", kind="mitre_attack", reliability="A")
    stats = ingest.ingest_stix(db, attack_src, [o for o in fixture_json("attack.json")["objects"] if not o.get("x_mitre_deprecated")])
    db.commit()
    assert stats.stored == 5
    feed = make_source("feed")
    ingest.ingest_records(db, feed, [Record("domain", "dridex-c2.example", malware=["Bugat v5"], attack_ids=["T1071.001"])])
    db.commit()
    ind = db.scalars(select(StixObject).where(StixObject.type == "indicator")).one()
    targets = set(db.scalars(select(Relationship.target_ref).where(Relationship.source_ref == ind.id)).all())
    assert "malware--44444444-4444-4444-8444-444444444444" in targets  # matched by ATT&CK alias
    assert "attack-pattern--22222222-2222-4222-8222-222222222222" in targets


def test_taxii_indicators_rekeyed_complex_kept(db, make_source):
    src = make_source("isac")
    objs = fixture_json("taxii_page1.json")["objects"] + fixture_json("taxii_page2.json")["objects"]
    ingest.ingest_stix(db, src, objs)
    db.commit()
    simple = db.scalars(select(Observable).where(Observable.value_norm == "isac-shared.example")).one()
    ind = db.get(StixObject, simple.object_id)
    assert ind.tlp == "green" and 75 <= ind.score <= 80  # base 80, a little decay since modified
    complex_ind = db.get(StixObject, "indicator--99999999-9999-4999-8999-999999999999")
    assert complex_ind is not None and complex_ind.score is None


def test_cve_records(db, make_source):
    src = make_source("kev", reliability="A")
    ingest.ingest_records(db, src, [Record("cve", "CVE-2026-12345", labels=["known-exploited"], description="x",
                                           extra={"product": "Gateway"})])
    ingest.ingest_records(db, src, [Record("cve", "CVE-2026-12345", labels=["known-exploited"], description="x",
                                           extra={"product": "Gateway"})])
    db.commit()
    vuln = db.scalars(select(StixObject).where(StixObject.type == "vulnerability")).one()
    assert vuln.name == "CVE-2026-12345"
    assert db.scalar(select(func.count()).select_from(Event).where(Event.object_id == vuln.id)) == 1


def test_decay_expires_old_indicators(db, make_source):
    src = make_source(reliability="C", confidence=50)
    old = now_utc() - timedelta(days=120)
    ingest.ingest_records(db, src, [Record("ipv4", "203.0.113.77", first_seen=old, last_seen=old)])
    db.commit()
    ind = db.scalars(select(StixObject).where(StixObject.type == "indicator")).one()
    assert ind.status == "expired"
    ingest.ingest_records(db, src, [Record("ipv4", "203.0.113.77")])  # seen again today
    db.commit()
    db.refresh(ind)
    assert ind.status == "active"
    res = ingest.decay_all(db)
    assert res["indicators"] == 1


def test_job_queue_skip_locked(db):
    j1 = jobqueue.enqueue(db, "decay", {})
    assert jobqueue.enqueue(db, "decay", {}).id == j1.id  # deduped
    db.commit()
    claimed = jobqueue.claim(db, "w1")
    assert claimed.id == j1.id and claimed.status == "running"
    assert jobqueue.claim(db, "w2") is None
    jobqueue.fail(db, claimed, "boom")
    assert claimed.status == "queued" and claimed.run_after > now_utc()
    claimed.attempts = claimed.max_attempts
    jobqueue.fail(db, claimed, "boom")
    assert claimed.status == "dead"
    db.commit()
    assert db.scalar(select(func.count()).select_from(Job)) == 1
