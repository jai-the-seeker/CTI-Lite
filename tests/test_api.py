import json

from sqlalchemy import select

from conftest import auth
from cti_lite import ingest
from cti_lite.auth import create_key
from cti_lite.models import AllowlistEntry, ApiKey
from cti_lite.records import Record
from cti_lite.stix import now_utc


def seed(db, make_source):
    src = make_source("feed", reliability="B", confidence=80)
    ingest.ingest_records(db, src, [
        Record("ipv4", "203.0.113.10", malware=["Dridex"], labels=["botnet_cc"]),
        Record("domain", "bad.example"),
        Record("domain", "secret.example", tlp="red"),
    ])
    db.commit()
    return src


def test_auth_required_and_scopes(client, db, keys):
    assert client.get("/v1/health").status_code == 401
    assert client.get("/v1/health", headers=auth("ctl_wrong")).status_code == 401
    assert client.get("/v1/health", headers=auth(keys["lm"])).status_code == 200
    assert client.get("/v1/sync/changes", headers=auth(keys["readonly"])).status_code == 403
    assert client.get("/v1/admin/sources", headers=auth(keys["lm"])).status_code == 403
    assert client.get("/v1/admin/sources", headers=auth(keys["admin"])).status_code == 200


def test_revoked_key_and_ip_allowlist(client, db):
    key, raw = create_key(db, "revoke-me")
    _, ip_raw = create_key(db, "ip-locked", ip_allowlist=["192.0.2.0/24"])
    db.commit()
    assert client.get("/v1/health", headers=auth(raw)).status_code == 200
    key = db.scalars(select(ApiKey).where(ApiKey.name == "revoke-me")).one()
    key.revoked_at = now_utc()
    db.commit()
    assert client.get("/v1/health", headers=auth(raw)).status_code == 401
    assert client.get("/v1/health", headers=auth(ip_raw)).status_code == 401  # test client is not in 192.0.2.0/24


def test_lookup(client, db, keys, make_source):
    seed(db, make_source)
    r = client.post("/v1/lookup", headers=auth(keys["lm"]), json={"observables": [
        {"value": "203.0.113.10"}, {"value": "hxxp://nothing[.]example/"}, {"value": "8.8.8.8"},
        {"value": "???"}, {"value": "secret.example"}]})
    assert r.status_code == 200
    res = r.json()["results"]
    assert res[0]["verdict"] == "malicious" and res[0]["related"]["malware"] == ["Dridex"] and res[0]["sources"] == ["feed"]
    assert res[1]["verdict"] == "unknown"
    assert res[2]["verdict"] == "allowlisted"
    assert res[3]["verdict"] == "invalid"
    assert res[4]["verdict"] == "unknown"  # TLP:RED is above this key's amber ceiling


def test_sync_snapshot_then_changes(client, db, keys, make_source):
    src = seed(db, make_source)
    snap = client.get("/v1/sync/snapshot", headers=auth(keys["lm"]) | {"Accept-Encoding": "gzip"})
    assert snap.status_code == 200
    bundle = snap.json()
    cursor = int(snap.headers["x-cti-lite-cursor"])
    names = {o.get("name") for o in bundle["objects"] if o["type"] == "indicator"}
    assert names == {"203.0.113.10", "bad.example"}
    assert bundle["x_cti_lite_cursor"] == cursor

    empty = client.get(f"/v1/sync/changes?cursor={cursor}", headers=auth(keys["lm"])).json()
    assert empty["changes"] == [] and empty["next_cursor"] == cursor

    ingest.ingest_records(db, src, [Record("url", "http://new.example/x")])
    db.commit()
    ch = client.get(f"/v1/sync/changes?cursor={cursor}", headers=auth(keys["lm"])).json()
    upserts = [c for c in ch["changes"] if c["action"] == "upsert" and c["object"]["type"] == "indicator"]
    assert [c["object"]["name"] for c in upserts] == ["http://new.example/x"]
    assert ch["next_cursor"] > cursor and ch["has_more"] is False

    page = client.get("/v1/sync/changes?cursor=0&limit=2", headers=auth(keys["lm"])).json()
    assert page["has_more"] is True and len(page["changes"]) <= 2


def test_sightings_false_positive_caps_score_and_proposes_allowlist(client, db, keys, make_source):
    seed(db, make_source)
    r = client.post("/v1/sightings", headers=auth(keys["lm"]),
                    json={"value": "bad.example", "verdict": "false_positive", "alert_ref": "case-42"})
    assert r.status_code == 201 and r.json()["score"] <= 10
    pending = db.scalars(select(AllowlistEntry).where(AllowlistEntry.value == "bad.example")).one()
    assert pending.status == "pending"
    r = client.post("/v1/sightings", headers=auth(keys["lm"]), json={"value": "203.0.113.10", "verdict": "true_positive"})
    assert r.json()["score"] == 95  # base 80 plus 15 for a recent true positive
    assert client.post("/v1/sightings", headers=auth(keys["lm"]), json={"value": "unknown.example"}).status_code == 404


def test_objects_and_search(client, db, keys, make_source):
    seed(db, make_source)
    s = client.get("/v1/search?q=dridex", headers=auth(keys["lm"])).json()["results"]
    assert s[0]["type"] == "malware"
    ent = client.get(f"/v1/objects/{s[0]['id']}", headers=auth(keys["lm"])).json()
    assert ent["relationships"][0]["relationship_type"] == "indicates"
    assert client.get("/v1/objects/indicator--nope", headers=auth(keys["lm"])).status_code == 404


def test_admin_sources_allowlist_upload(client, db, keys):
    h = auth(keys["admin"])
    r = client.post("/v1/admin/sources", headers=h, json={"name": "my-list", "kind": "blocklist",
                                                         "config": {"url": "https://lists.example/a.txt"}})
    assert r.status_code == 201
    assert client.post("/v1/admin/sources", headers=h, json={"name": "x", "kind": "nope"}).status_code == 422
    run = client.post(f"/v1/admin/sources/{r.json()['id']}/run", headers=h)
    assert run.status_code == 202
    a = client.post("/v1/admin/allowlist", headers=h, json={"type": "domain", "value": "Corp.Example", "include_subdomains": True})
    assert a.json()["value"] == "corp.example"
    csv_body = "type,value,labels,malware\ndomain,upload-bad.example,phishing,\nipv4,198.51.100.9,,Emotet\n,sub.corp.example,,\n"
    up = client.post("/v1/admin/upload", headers=h, files={"file": ("iocs.csv", csv_body, "text/csv")})
    assert up.status_code == 200 and up.json()["stored"] == 3 and up.json()["allowlisted"] == 1
    bundle = {"type": "bundle", "id": "bundle--1", "objects": [{"type": "malware", "id": "malware--abcdef01-0000-4000-8000-000000000001",
              "spec_version": "2.1", "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z", "name": "UpRAT", "is_family": True}]}
    up2 = client.post("/v1/admin/upload", headers=h, files={"file": ("b.json", json.dumps(bundle), "application/json")})
    assert up2.json()["stored"] == 1


def test_openapi_and_root(client):
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/healthz").json() == {"status": "ok"}
