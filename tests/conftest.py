"""Tests need PostgreSQL. Set CTI_TEST_DATABASE_URL, e.g.
postgresql+psycopg://cti:cti@localhost:5432/cti_test (the database is wiped)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx
import pytest

FIXTURES = Path(__file__).parent / "fixtures"
TEST_DB = os.environ.get("CTI_TEST_DATABASE_URL")


def fixture_json(name: str):
    return json.loads((FIXTURES / name).read_text())


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def mock_client(routes: dict[str, bytes | dict | list | tuple]) -> httpx.Client:
    """routes: url prefix -> body (bytes, or JSON-able) or (status, body)."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        for prefix, body in sorted(routes.items(), key=lambda kv: -len(kv[0])):
            if url.startswith(prefix):
                status = 200
                if isinstance(body, tuple):
                    status, body = body
                if isinstance(body, (dict, list)):
                    return httpx.Response(status, json=body)
                return httpx.Response(status, content=body)
        return httpx.Response(404, content=b"not mocked: " + url.encode())

    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture(scope="session")
def db_url():
    if not TEST_DB:
        pytest.skip("CTI_TEST_DATABASE_URL is not set")
    os.environ["CTI_DATABASE_URL"] = TEST_DB
    os.environ["CTI_SECURE_COOKIES"] = "false"
    from cti_lite.config import get_settings
    from cti_lite.db import Base, get_engine, init_db, reset_engine

    get_settings.cache_clear()
    reset_engine()
    from cti_lite import models  # noqa: F401

    Base.metadata.drop_all(get_engine())
    init_db()
    return TEST_DB


@pytest.fixture()
def db(db_url):
    from sqlalchemy import text

    from cti_lite.db import Base, get_engine, session_factory

    with get_engine().begin() as conn:
        names = ", ".join(t.name for t in reversed(Base.metadata.sorted_tables))
        conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    session = session_factory()()
    yield session
    session.close()


@pytest.fixture()
def settings(db_url):
    from cti_lite.config import get_settings

    return get_settings()


@pytest.fixture()
def make_source(db):
    from cti_lite.models import Source

    def _make(name="test-feed", kind="blocklist", reliability="B", confidence=60, config=None, tlp="clear"):
        src = Source(name=name, kind=kind, reliability=reliability, default_confidence=confidence,
                     config=config or {}, default_tlp=tlp, interval_minutes=60, enabled=True)
        db.add(src)
        db.flush()
        return src

    return _make


@pytest.fixture()
def keys(db):
    from cti_lite.auth import create_key

    _, lm = create_key(db, "logmanthan-test")
    _, admin = create_key(db, "admin-test", ["admin"])
    _, readonly = create_key(db, "lookup-only", ["lookup:read"], tlp_max="clear")
    db.commit()
    return {"lm": lm, "admin": admin, "readonly": readonly}


@pytest.fixture()
def client(db):
    from fastapi.testclient import TestClient

    from cti_lite.main import create_app

    with TestClient(create_app()) as c:
        yield c


def auth(key: str) -> dict:
    return {"Authorization": f"Bearer {key}"}
