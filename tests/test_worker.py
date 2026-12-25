import hashlib
import hmac
import json

import httpx
from sqlalchemy import select

from conftest import fixture_json, mock_client
from cti_lite import worker
from cti_lite.auth import create_key
from cti_lite.models import Source, StixObject
from cti_lite.sources import seed_default_sources


def test_seed_disables_feeds_without_keys(db, settings):
    names = seed_default_sources(db, settings)
    db.commit()
    tf = db.scalars(select(Source).where(Source.name == "abusech-threatfox")).one()
    kev = db.scalars(select(Source).where(Source.name == "cisa-kev")).one()
    assert not tf.enabled and kev.enabled and len(names) == 7
    assert seed_default_sources(db, settings) == []


def test_run_source_updates_cursor_and_health(db, settings, make_source):
    src = make_source("kev", kind="cisa_kev", reliability="A")
    client = mock_client({"https://www.cisa.gov/": fixture_json("kev.json")})
    out = worker.run_source(db, src, settings, client)
    db.commit()
    assert out["stored"] == 1 and src.cursor == {"catalog_version": "2026.12.24"} and src.last_error is None
    assert db.scalars(select(StixObject).where(StixObject.type == "vulnerability")).one()


def test_schedule_and_decay_jobs(db, settings, make_source):
    make_source("a")
    assert worker.schedule_due_sources(db) == 1
    assert worker.schedule_due_sources(db) == 0  # next_run_at moved forward
    assert worker.schedule_decay(db, settings) is True
    assert worker.schedule_decay(db, settings) is False


def test_webhook_nudge_is_signed_and_carries_no_intel(db, settings, make_source):
    from cti_lite import ingest
    from cti_lite.records import Record

    key, _ = create_key(db, "lm", webhook_url="https://logmanthan.example/hooks/cti")
    ingest.ingest_records(db, make_source(), [Record("domain", "nudge.example")])
    db.commit()
    seen = {}

    def handler(request: httpx.Request):
        seen["body"] = request.content
        seen["sig"] = request.headers["x-cti-lite-signature"]
        return httpx.Response(204)

    sent = worker.nudge_webhooks(db, settings, httpx.Client(transport=httpx.MockTransport(handler)))
    assert sent == 1
    body = json.loads(seen["body"])
    assert set(body) == {"event", "latest_seq"}
    expected = hmac.new(key.webhook_secret.encode(), seen["body"], hashlib.sha256).hexdigest()
    assert seen["sig"] == f"sha256={expected}"
    assert worker.nudge_webhooks(db, settings, httpx.Client(transport=httpx.MockTransport(handler))) == 0
