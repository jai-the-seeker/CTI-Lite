"""Default feeds. Feeds that need a key start disabled until the key is set."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .models import Source

DEFAULT_SOURCES = [
    {"name": "abusech-threatfox", "kind": "threatfox", "reliability": "B", "default_confidence": 60,
     "interval_minutes": 30, "config": {"days": 1, "auth_key_env": "CTI_ABUSECH_AUTH_KEY"}, "needs": "abusech_auth_key",
     "terms": "abuse.ch terms of use; check commercial use before production"},
    {"name": "abusech-urlhaus", "kind": "urlhaus", "reliability": "B", "default_confidence": 70,
     "interval_minutes": 30, "config": {"auth_key_env": "CTI_ABUSECH_AUTH_KEY"}, "needs": "abusech_auth_key",
     "terms": "abuse.ch terms of use; check commercial use before production"},
    {"name": "abusech-malwarebazaar", "kind": "malwarebazaar", "reliability": "B", "default_confidence": 80,
     "interval_minutes": 60, "config": {"auth_key_env": "CTI_ABUSECH_AUTH_KEY"}, "needs": "abusech_auth_key",
     "terms": "abuse.ch terms of use; check commercial use before production"},
    {"name": "abusech-feodo", "kind": "feodo", "reliability": "A", "default_confidence": 85,
     "interval_minutes": 60, "config": {}, "terms": "abuse.ch terms of use"},
    {"name": "cisa-kev", "kind": "cisa_kev", "reliability": "A", "default_confidence": 100,
     "interval_minutes": 1440, "config": {}, "terms": "Public domain (US government work)"},
    {"name": "mitre-attack-enterprise", "kind": "mitre_attack", "reliability": "A", "default_confidence": 100,
     "interval_minutes": 10080, "config": {}, "terms": "MITRE ATT&CK terms of use"},
    {"name": "alienvault-otx", "kind": "otx", "reliability": "C", "default_confidence": 50,
     "interval_minutes": 60, "config": {"api_key_env": "CTI_OTX_API_KEY"}, "needs": "otx_api_key",
     "terms": "AlienVault OTX terms of use"},
]


def seed_default_sources(session: Session, settings: Settings) -> list[str]:
    created = []
    for spec in DEFAULT_SOURCES:
        spec = dict(spec)
        needs = spec.pop("needs", None)
        if session.scalars(select(Source).where(Source.name == spec["name"])).first():
            continue
        enabled = True if needs is None else bool(getattr(settings, needs, ""))
        session.add(Source(**spec, enabled=enabled))
        created.append(spec["name"] + ("" if enabled else " (disabled until its key is set)"))
    session.flush()
    return created


def get_or_create_upload_source(session: Session, name: str = "analyst-upload") -> Source:
    src = session.scalars(select(Source).where(Source.name == name)).first()
    if src is None:
        src = Source(name=name, kind="upload", reliability="B", default_confidence=70, interval_minutes=10_000_000,
                     enabled=False, config={}, terms="Uploaded by an analyst")
        session.add(src)
        session.flush()
    return src
