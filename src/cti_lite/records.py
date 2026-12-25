"""The common record every connector produces before the shared pipeline takes over."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Record:
    type: str                      # short type: ipv4, domain, url, sha256, cve, ...
    value: str
    labels: list[str] = field(default_factory=list)
    malware: list[str] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)   # e.g. T1071.001
    confidence: int | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    description: str | None = None
    references: list[str] = field(default_factory=list)
    tlp: str | None = None
    name: str | None = None        # for CVEs: vulnerability name
    extra: dict = field(default_factory=dict)


@dataclass
class PullResult:
    records: list[Record] = field(default_factory=list)
    stix_objects: list[dict] = field(default_factory=list)
    cursor: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
