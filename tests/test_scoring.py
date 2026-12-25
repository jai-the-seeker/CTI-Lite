from datetime import datetime, timedelta, timezone

from cti_lite import scoring
from cti_lite.scoring import SourceReport

NOW = datetime(2026, 12, 25, tzinfo=timezone.utc)


def test_base_score_and_corroboration():
    one = scoring.compute("domain", [SourceReport("B", 60, NOW)], NOW)
    assert one.score == round(0.6 * 80 + 0.4 * 60) == 72
    two = scoring.compute("domain", [SourceReport("B", 60, NOW), SourceReport("C", 50, NOW)], NOW)
    assert two.score == 82
    three = scoring.compute("domain", [SourceReport("C", 50, NOW)] * 4, NOW)
    assert three.score == round(0.6 * 60 + 0.4 * 50) + 20


def test_decay_halves_after_half_life():
    fresh = scoring.compute("ipv4", [SourceReport("A", 100, NOW)], NOW)
    old = scoring.compute("ipv4", [SourceReport("A", 100, NOW - timedelta(days=14))], NOW)
    assert fresh.score == 100 and old.score == 50
    assert old.valid_until is not None and old.status == "active"


def test_expiry_and_no_decay_for_cve():
    gone = scoring.compute("ipv4", [SourceReport("C", 50, NOW - timedelta(days=60))], NOW)
    assert gone.status == "expired"
    cve = scoring.compute("cve", [SourceReport("A", 100, NOW - timedelta(days=900))], NOW)
    assert cve.score == 100 and cve.valid_until is None


def test_sightings_and_false_positive():
    seen = scoring.compute("domain", [SourceReport("C", 50, NOW)], NOW, last_true_positive=NOW - timedelta(days=1))
    assert seen.score == 56 + 15
    fp = scoring.compute("domain", [SourceReport("A", 100, NOW)], NOW, false_positive_active=True)
    assert fp.score == 10 and fp.status == "expired"
    allow = scoring.compute("domain", [SourceReport("A", 100, NOW)], NOW, allowlisted=True)
    assert allow.status == "allowlisted" and allow.score <= 10


def test_verdicts():
    assert scoring.verdict(80, "active") == "malicious"
    assert scoring.verdict(60, "active") == "suspicious"
    assert scoring.verdict(30, "active") == "known"
    assert scoring.verdict(80, "expired") == "unknown"
    assert scoring.verdict(5, "allowlisted") == "allowlisted"
