"""API keys: one per LogManthan deployment, scoped, hashed at rest, revocable."""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import timedelta

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_db, session_factory
from .models import ApiKey
from .stix import normalize_tlp, now_utc, tlp_rank

SCOPES = {"sync:read", "lookup:read", "mcp:read", "sightings:write", "admin"}
DEFAULT_SCOPES = ["sync:read", "lookup:read", "mcp:read", "sightings:write"]
KEY_PREFIX = "ctl_"


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def generate_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


def create_key(session: Session, name: str, scopes: list[str] | None = None, tlp_max: str = "amber",
               ip_allowlist: list[str] | None = None, webhook_url: str | None = None) -> tuple[ApiKey, str]:
    scopes = scopes or list(DEFAULT_SCOPES)
    bad = set(scopes) - SCOPES
    if bad:
        raise ValueError(f"unknown scopes: {', '.join(sorted(bad))}")
    for cidr in ip_allowlist or []:
        ipaddress.ip_network(cidr, strict=False)
    raw = generate_key()
    key = ApiKey(name=name, prefix=raw[:12], key_hash=hash_key(raw), scopes=sorted(set(scopes)),
                 tlp_max=normalize_tlp(tlp_max), ip_allowlist=list(ip_allowlist or []), webhook_url=webhook_url,
                 webhook_secret=secrets.token_urlsafe(32) if webhook_url else None)
    session.add(key)
    session.flush()
    return key, raw


@dataclass
class Caller:
    key_id: int
    name: str
    scopes: set[str]
    tlp_max: str
    allowed_tlps: list[str] = field(default_factory=list)

    def has(self, scope: str) -> bool:
        return scope in self.scopes or "admin" in self.scopes


class _RateLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._buckets: dict[int, tuple[float, float]] = {}

    def allow(self, key_id: int, per_minute: int) -> bool:
        if per_minute <= 0:
            return True
        now = time.monotonic()
        rate = per_minute / 60.0
        with self._lock:
            tokens, last = self._buckets.get(key_id, (float(per_minute), now))
            tokens = min(float(per_minute), tokens + (now - last) * rate)
            if tokens < 1:
                self._buckets[key_id] = (tokens, now)
                return False
            self._buckets[key_id] = (tokens - 1, now)
            return True


rate_limiter = _RateLimiter()


def _allowed_tlps(tlp_max: str) -> list[str]:
    from .stix import TLP_ORDER

    return TLP_ORDER[: tlp_rank(tlp_max) + 1]


def resolve_key(session: Session, raw: str | None, client_ip: str | None) -> Caller | None:
    if not raw or not raw.startswith(KEY_PREFIX):
        return None
    key = session.scalars(select(ApiKey).where(ApiKey.key_hash == hash_key(raw))).first()
    if key is None or key.revoked_at is not None:
        return None
    if key.ip_allowlist:
        try:
            ip = ipaddress.ip_address(client_ip or "")
        except ValueError:
            return None
        if not any(ip in ipaddress.ip_network(c, strict=False) for c in key.ip_allowlist):
            return None
    now = now_utc()
    if key.last_used_at is None or now - key.last_used_at > timedelta(minutes=5):
        key.last_used_at = now
        session.commit()
    return Caller(key.id, key.name, set(key.scopes or []), key.tlp_max, _allowed_tlps(key.tlp_max))


def bearer(request: Request) -> str | None:
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return None


def get_caller(request: Request, session: Session = Depends(get_db)) -> Caller:
    caller = resolve_key(session, bearer(request), request.client.host if request.client else None)
    if caller is None:
        raise HTTPException(status_code=401, detail="missing, invalid or revoked API key",
                            headers={"WWW-Authenticate": "Bearer"})
    if not rate_limiter.allow(caller.key_id, get_settings().rate_limit_per_minute):
        raise HTTPException(status_code=429, detail="rate limit exceeded")
    return caller


def require(scope: str):
    def dep(caller: Caller = Depends(get_caller)) -> Caller:
        if not caller.has(scope):
            raise HTTPException(status_code=403, detail=f"key lacks scope {scope}")
        return caller

    return dep


def caller_from_raw(raw: str | None, client_ip: str | None) -> Caller | None:
    """Resolve a key outside FastAPI dependencies (MCP and UI)."""
    session = session_factory()()
    try:
        return resolve_key(session, raw, client_ip)
    finally:
        session.close()
