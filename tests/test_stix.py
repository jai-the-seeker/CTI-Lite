import pytest

from cti_lite import stix


@pytest.mark.parametrize("value,expected", [
    ("203.0.113.5", "ipv4"), ("203.0.113.5:8080", "ipv4"), ("2001:db8::1", "ipv6"), ("Evil.Example", "domain"),
    ("hxxp://bad[.]example/x", "url"), ("a" * 32, "md5"), ("b" * 40, "sha1"), ("c" * 64, "sha256"),
    ("user@bad.example", "email"), ("cve-2024-1234", "cve"), ("not a thing", None),
])
def test_detect_type(value, expected):
    assert stix.detect_type(value) == expected


def test_canonicalize():
    assert stix.canonicalize("url", "HXXP://Bad[.]Example/x#frag") == "http://bad.example/x"
    assert stix.canonicalize("ipv4", "203.0.113.5:443") == "203.0.113.5"
    assert stix.canonicalize("domain", "Evil.Example.") == "evil.example"
    assert stix.canonicalize("sha256", "C" * 64) == "c" * 64
    assert stix.canonicalize("cve", "cve-2024-1234") == "CVE-2024-1234"
    with pytest.raises(ValueError):
        stix.canonicalize("ipv4", "2001:db8::1")
    with pytest.raises(ValueError):
        stix.canonicalize("md5", "xyz")


def test_deterministic_ids_and_patterns():
    assert stix.sco_id("ipv4", "203.0.113.5") == stix.sco_id("ipv4", "203.0.113.5")
    assert stix.sco_id("ipv4", "203.0.113.5") != stix.sco_id("ipv4", "203.0.113.6")
    p = stix.pattern_for("domain", "o'neil.example")
    assert p == "[domain-name:value = 'o\\'neil.example']"
    assert stix.parse_simple_pattern(p) is None or stix.parse_simple_pattern(p)[0] == "domain"
    assert stix.parse_simple_pattern("[file:hashes.'SHA-256' = '" + "A" * 64 + "']") == ("sha256", "a" * 64)
    assert stix.parse_simple_pattern("[ipv4-addr:value = '1.2.3.4'] AND [x:y = 'z']") is None


def test_tlp():
    assert stix.normalize_tlp("TLP:WHITE") == "clear"
    assert stix.tlp_rank("red") > stix.tlp_rank("amber")
    with pytest.raises(ValueError):
        stix.normalize_tlp("purple")


def test_parse_ts():
    assert stix.parse_ts("2026-12-24 10:00:00 UTC").isoformat() == "2026-12-24T10:00:00+00:00"
    assert stix.parse_ts("2026-12-24").day == 24
    assert stix.parse_ts("1766700000").year == 2025 or stix.parse_ts("1766700000").year == 2026
    assert stix.parse_ts("garbage") is None
