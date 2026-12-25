"""STIX 2.1 helpers: value canonicalisation, deterministic ids, simple patterns, TLP markings."""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

# Namespace defined by the STIX 2.1 spec for deterministic SCO identifiers.
STIX_SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
# Our own namespace for deterministic SDO ids (indicators, malware by name, CVEs, identities).
CTI_LITE_NAMESPACE = uuid.UUID("6f3c1b0e-2f5a-5d8b-9a77-1c2e4c71e0a1")

# TLP marking-definition ids published in the STIX 2.1 specification.
TLP_MARKINGS = {
    "clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
MARKING_TO_TLP = {v: k for k, v in TLP_MARKINGS.items()}
TLP_ORDER = ["clear", "green", "amber", "amber+strict", "red"]


def tlp_rank(tlp: str) -> int:
    tlp = normalize_tlp(tlp)
    return TLP_ORDER.index(tlp)


def normalize_tlp(tlp: str | None) -> str:
    t = (tlp or "clear").strip().lower().removeprefix("tlp:")
    if t == "white":
        t = "clear"
    if t not in TLP_ORDER:
        raise ValueError(f"unknown TLP {tlp!r}")
    return t


def marking_for(tlp: str) -> str:
    t = normalize_tlp(tlp)
    # amber+strict has no STIX 2.1 spec marking id; it is carried as amber plus our column.
    return TLP_MARKINGS["amber" if t == "amber+strict" else t]


# Short observable types used across CTI Lite, mapped to STIX.
OBS_TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "cve"]
TYPE_ALIASES = {
    "ipv4-addr": "ipv4", "ip": "ipv4", "ipv4": "ipv4", "ip:port": "ipv4",
    "ipv6-addr": "ipv6", "ipv6": "ipv6",
    "domain-name": "domain", "domain": "domain", "hostname": "domain", "fqdn": "domain",
    "url": "url", "uri": "url",
    "md5": "md5", "md5_hash": "md5", "filehash-md5": "md5", "file:md5": "md5",
    "sha1": "sha1", "sha-1": "sha1", "sha1_hash": "sha1", "filehash-sha1": "sha1", "file:sha1": "sha1",
    "sha256": "sha256", "sha-256": "sha256", "sha256_hash": "sha256", "filehash-sha256": "sha256", "file:sha256": "sha256",
    "email": "email", "email-addr": "email", "email-src": "email", "email-dst": "email",
    "cve": "cve", "vulnerability": "cve",
}
HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
HASH_LEN = {"md5": 32, "sha1": 40, "sha256": 64}

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")


def canonical_type(t: str | None) -> str | None:
    if not t:
        return None
    return TYPE_ALIASES.get(t.strip().lower())


def refang(value: str) -> str:
    v = value.strip()
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    v = re.sub(r"^fxp", "ftp", v, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"), ("[://]", "://"), ("[@]", "@")):
        v = v.replace(a, b)
    return v


def detect_type(value: str) -> str | None:
    v = refang(value)
    lv = v.lower()
    if re.match(r"^[a-z][a-z0-9+.-]*://", lv):
        return "url"
    if _CVE_RE.match(v.upper()):
        return "cve"
    host = lv.rsplit(":", 1)[0] if lv.count(":") == 1 else lv
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    if _HEX_RE.match(lv):
        for t, n in HASH_LEN.items():
            if len(lv) == n:
                return t
    if _EMAIL_RE.match(lv):
        return "email"
    if _DOMAIN_RE.match(lv.rstrip(".")):
        return "domain"
    return None


def canonicalize(obs_type: str, value: str) -> str:
    """Return the canonical form of a value, or raise ValueError if it is not valid for the type."""
    t = canonical_type(obs_type)
    if t is None:
        raise ValueError(f"unsupported type {obs_type!r}")
    v = refang(value)
    if not v:
        raise ValueError("empty value")
    if t in ("ipv4", "ipv6"):
        host = v
        if t == "ipv4" and host.count(":") == 1:
            host = host.split(":", 1)[0]
        host = host.strip("[]")
        if t == "ipv6" and "]" in v:
            host = v.split("]")[0].strip("[")
        ip = ipaddress.ip_address(host)
        if (ip.version == 4) != (t == "ipv4"):
            raise ValueError("address family does not match type")
        return ip.compressed
    if t == "domain":
        d = v.lower().rstrip(".")
        if not _DOMAIN_RE.match(d):
            raise ValueError("invalid domain")
        return d
    if t == "url":
        parts = urlsplit(v)
        if not parts.scheme or not parts.netloc:
            raise ValueError("invalid url")
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, ""))
    if t in HASH_LEN:
        h = v.lower()
        if len(h) != HASH_LEN[t] or not _HEX_RE.match(h):
            raise ValueError("invalid hash")
        return h
    if t == "email":
        e = v.lower()
        if not _EMAIL_RE.match(e):
            raise ValueError("invalid email")
        return e
    if t == "cve":
        c = v.upper()
        if not _CVE_RE.match(c):
            raise ValueError("invalid CVE id")
        return c
    raise ValueError(f"unsupported type {obs_type!r}")


def _canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sco_id(obs_type: str, value: str) -> str | None:
    """Deterministic STIX 2.1 SCO id for an observable (None for CVEs, which are SDOs)."""
    t = canonical_type(obs_type)
    if t == "ipv4":
        return f"ipv4-addr--{uuid.uuid5(STIX_SCO_NAMESPACE, _canonical_json({'value': value}))}"
    if t == "ipv6":
        return f"ipv6-addr--{uuid.uuid5(STIX_SCO_NAMESPACE, _canonical_json({'value': value}))}"
    if t == "domain":
        return f"domain-name--{uuid.uuid5(STIX_SCO_NAMESPACE, _canonical_json({'value': value}))}"
    if t == "url":
        return f"url--{uuid.uuid5(STIX_SCO_NAMESPACE, _canonical_json({'value': value}))}"
    if t == "email":
        return f"email-addr--{uuid.uuid5(STIX_SCO_NAMESPACE, _canonical_json({'value': value}))}"
    if t in HASH_NAMES:
        return f"file--{uuid.uuid5(STIX_SCO_NAMESPACE, _canonical_json({'hashes': {HASH_NAMES[t]: value}}))}"
    return None


def sco_object(obs_type: str, value: str) -> dict | None:
    t = canonical_type(obs_type)
    oid = sco_id(t, value)
    if oid is None:
        return None
    stix_type = oid.split("--", 1)[0]
    obj = {"type": stix_type, "spec_version": "2.1", "id": oid}
    if t in HASH_NAMES:
        obj["hashes"] = {HASH_NAMES[t]: value}
    else:
        obj["value"] = value
    return obj


def _escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("'", "\\'")


def pattern_for(obs_type: str, value: str) -> str:
    t = canonical_type(obs_type)
    path = {
        "ipv4": "ipv4-addr:value", "ipv6": "ipv6-addr:value", "domain": "domain-name:value",
        "url": "url:value", "email": "email-addr:value",
        "md5": "file:hashes.MD5", "sha1": "file:hashes.'SHA-1'", "sha256": "file:hashes.'SHA-256'",
    }.get(t or "")
    if path is None:
        raise ValueError(f"no pattern for type {obs_type!r}")
    return f"[{path} = '{_escape(value)}']"


_PATTERN_RE = re.compile(
    r"^\[\s*(?P<path>[a-z0-9-]+:[A-Za-z0-9_.'\-]+)\s*=\s*'(?P<value>(?:[^'\\]|\\.)*)'\s*\]$"
)
_PATH_TO_TYPE = {
    "ipv4-addr:value": "ipv4", "ipv6-addr:value": "ipv6", "domain-name:value": "domain",
    "url:value": "url", "email-addr:value": "email",
    "file:hashes.md5": "md5", "file:hashes.'md5'": "md5",
    "file:hashes.'sha-1'": "sha1", "file:hashes.sha1": "sha1", "file:hashes.'sha1'": "sha1",
    "file:hashes.'sha-256'": "sha256", "file:hashes.sha256": "sha256", "file:hashes.'sha256'": "sha256",
}


def parse_simple_pattern(pattern: str) -> tuple[str, str] | None:
    """Return (type, canonical value) for a single-comparison STIX pattern, else None."""
    m = _PATTERN_RE.match(pattern.strip())
    if not m:
        return None
    t = _PATH_TO_TYPE.get(m.group("path").lower())
    if t is None:
        return None
    raw = re.sub(r"\\(.)", r"\1", m.group("value"))
    try:
        return t, canonicalize(t, raw)
    except ValueError:
        return None


def det_id(stix_type: str, key: str) -> str:
    return f"{stix_type}--{uuid.uuid5(CTI_LITE_NAMESPACE, f'{stix_type}:{key}')}"


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def ts(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_ts(value: str | int | float | None) -> datetime | None:
    """Parse the timestamp formats feeds use (ISO 8601, 'YYYY-MM-DD HH:MM:SS UTC', epoch)."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    s = str(value).strip().replace(" UTC", "").replace("Z", "+00:00")
    if len(s) == 10:
        s += "T00:00:00"
    s = s.replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
