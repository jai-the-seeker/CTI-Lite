"""Indicator score from 0 to 100 (see docs/design/cti-lite-design.md, section 6)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta

RELIABILITY = {"A": 100, "B": 80, "C": 60, "D": 40, "E": 20, "F": 50}

# Days for the base score to halve; None means no decay.
HALF_LIFE_DAYS: dict[str, float | None] = {
    "ipv4": 14, "ipv6": 14, "url": 30, "domain": 60, "email": 60,
    "md5": 365, "sha1": 365, "sha256": 365, "cve": None,
}

BLOCK_GRADE = 75
ALERT_GRADE = 50
CONTEXT_GRADE = 25
FALSE_POSITIVE_CAP = 10
SIGHTING_WINDOW = timedelta(days=7)


@dataclass
class SourceReport:
    reliability: str
    confidence: int
    last_seen: datetime


@dataclass
class ScoreResult:
    score: int
    status: str  # active | expired | allowlisted
    valid_until: datetime | None


def base_score(reliability: str, confidence: int) -> float:
    r = RELIABILITY.get((reliability or "F").upper(), 50)
    c = max(0, min(100, confidence if confidence is not None else 50))
    return 0.6 * r + 0.4 * c


def compute(
    obs_type: str | None,
    reports: list[SourceReport],
    now: datetime,
    *,
    last_true_positive: datetime | None = None,
    false_positive_active: bool = False,
    allowlisted: bool = False,
    half_life_override: float | None = None,
) -> ScoreResult:
    if not reports:
        return ScoreResult(0, "expired", now)
    base = max(base_score(r.reliability, r.confidence) for r in reports)
    corrob = min(20, 10 * (len(reports) - 1))
    last_seen = max(r.last_seen for r in reports)
    seen = 15 if last_true_positive and now - last_true_positive <= SIGHTING_WINDOW else 0
    half_life = half_life_override if half_life_override is not None else HALF_LIFE_DAYS.get(obs_type or "", None)
    age_days = max(0.0, (now - last_seen).total_seconds() / 86400)
    decay = 0.5 ** (age_days / half_life) if half_life else 1.0
    score = int(round(max(0.0, min(100.0, base * decay + corrob + seen))))

    if allowlisted:
        return ScoreResult(min(score, FALSE_POSITIVE_CAP), "allowlisted", None)
    if false_positive_active:
        score = min(score, FALSE_POSITIVE_CAP)

    if score < CONTEXT_GRADE:
        return ScoreResult(score, "expired", now)

    valid_until = None
    if half_life and not false_positive_active:
        # Solve base * 0.5^(t/h) + corrob + seen = CONTEXT_GRADE for t, counted from last_seen.
        room = CONTEXT_GRADE - corrob - seen
        if room > 0 and base > room:
            t_days = half_life * math.log2(base / room)
            valid_until = last_seen + timedelta(days=t_days)
    return ScoreResult(score, "active", valid_until)


def verdict(score: int | None, status: str | None) -> str:
    if status == "allowlisted":
        return "allowlisted"
    if score is None or status == "expired":
        return "unknown"
    if score >= BLOCK_GRADE:
        return "malicious"
    if score >= ALERT_GRADE:
        return "suspicious"
    if score >= CONTEXT_GRADE:
        return "known"
    return "unknown"
