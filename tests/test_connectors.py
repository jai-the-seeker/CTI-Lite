import pytest

from conftest import fixture_bytes, fixture_json, mock_client
from cti_lite.config import Settings
from cti_lite.connectors import ConnectorError, get_connector
from cti_lite.models import Source


def make(kind, config=None, routes=None, **settings):
    src = Source(name=f"t-{kind}", kind=kind, config=config or {}, reliability="B", default_confidence=50,
                 default_tlp="clear", interval_minutes=60, enabled=True)
    return get_connector(src, Settings(**settings), mock_client(routes or {}))


def test_threatfox_parses_and_needs_key():
    with pytest.raises(ConnectorError):
        make("threatfox", routes={"https://threatfox-api.abuse.ch/": fixture_json("threatfox.json")}).pull({})
    c = make("threatfox", routes={"https://threatfox-api.abuse.ch/": fixture_json("threatfox.json")}, abusech_auth_key="k")
    res = c.pull({})
    types = [r.type for r in res.records]
    assert types == ["ipv4", "domain", "url", "sha256", "ipv4", "domain"]
    assert res.records[0].malware == ["Dridex"] and res.records[2].malware == []
    assert res.records[0].confidence == 75 and res.records[0].first_seen.year == 2026


def test_urlhaus_malwarebazaar_feodo():
    u = make("urlhaus", routes={"https://urlhaus-api.abuse.ch/": fixture_json("urlhaus.json")}, abusech_auth_key="k").pull({})
    assert u.records[0].type == "url" and "mirai" in u.records[0].labels
    m = make("malwarebazaar", routes={"https://mb-api.abuse.ch/": fixture_json("malwarebazaar.json")}, abusech_auth_key="k").pull({})
    assert sorted(r.type for r in m.records) == ["md5", "sha1", "sha256"] and m.records[0].malware == ["AgentTesla"]
    f = make("feodo", routes={"https://feodotracker.abuse.ch/": fixture_json("feodo.json")}).pull({})
    assert f.records[0].value == "203.0.113.50" and f.records[0].malware == ["QakBot"]


def test_kev_skips_unchanged_catalog():
    c = make("cisa_kev", routes={"https://www.cisa.gov/": fixture_json("kev.json")})
    res = c.pull({})
    assert res.records[0].value == "CVE-2026-12345" and "ransomware" in res.records[0].labels
    again = c.pull(res.cursor)
    assert again.records == [] and again.cursor == res.cursor


def test_attack_drops_deprecated_and_tracks_digest():
    c = make("mitre_attack", routes={"https://raw.githubusercontent.com/": fixture_bytes("attack.json")})
    res = c.pull({})
    assert len(res.stix_objects) == 5 and res.cursor["sha256"]
    assert c.pull(res.cursor).stix_objects == []


def test_misp_feed_uses_to_ids_and_galaxies():
    base = "https://misp.example/feed"
    c = make("misp_feed", {"url": base}, {f"{base}/manifest.json": fixture_json("misp_manifest.json"),
                                          f"{base}/5a1b2c3d": fixture_json("misp_event.json")})
    res = c.pull({})
    vals = sorted((r.type, r.value) for r in res.records)
    assert vals == [("domain", "login-portal.example"), ("ipv4", "198.51.100.77"), ("sha256", "d" * 64)]
    assert res.records[0].malware == ["Emotet"] and res.records[0].tlp == "green" and res.records[0].confidence == 85
    assert c.pull(res.cursor).records == []


def test_taxii_follows_next():
    coll = "https://taxii.example/api1/collections/abc/"

    import httpx

    def handler(request):
        if "next=page2" in str(request.url):
            return httpx.Response(200, json=fixture_json("taxii_page2.json"))
        assert request.headers["accept"].startswith("application/taxii+json")
        return httpx.Response(200, json=fixture_json("taxii_page1.json"), headers={"X-TAXII-Date-Added-Last": "2026-12-24T00:00:00Z"})

    src = Source(name="t", kind="taxii21", config={"collection_url": coll}, reliability="B", default_confidence=50,
                 default_tlp="clear", interval_minutes=60, enabled=True)
    c = get_connector(src, Settings(), httpx.Client(transport=httpx.MockTransport(handler)))
    res = c.pull({})
    assert len(res.stix_objects) == 3 and res.cursor == {"added_after": "2026-12-24T00:00:00Z"}


def test_blocklist_text_and_csv():
    t = make("blocklist", {"url": "https://lists.example/a.txt"}, {"https://lists.example/": fixture_bytes("blocklist.txt")}).pull({})
    assert [(r.type, r.value) for r in t.records] == [("ipv4", "203.0.113.200"), ("ipv4", "198.51.100.201"),
                                                      ("domain", "evil-download.example"), ("ipv4", "10.0.0.1")]
    csv_body = b"first_seen,dst_ip,port\n2026-12-24,203.0.113.7,443\n"
    c = make("blocklist", {"url": "https://lists.example/b.csv", "format": "csv", "column": "dst_ip"},
             {"https://lists.example/": csv_body}).pull({})
    assert [r.value for r in c.records] == ["203.0.113.7"]


def test_otx():
    c = make("otx", routes={"https://otx.alienvault.com/": fixture_json("otx.json")}, otx_api_key="k")
    res = c.pull({})
    assert [(r.type, r.value) for r in res.records] == [("domain", "otx-c2.example"), ("cve", "CVE-2026-12345")]
    assert res.records[0].attack_ids == ["T1071.001"] and res.cursor["modified_since"].startswith("2026-12-24")


def test_size_limit():
    c = make("blocklist", {"url": "https://lists.example/big"}, {"https://lists.example/": b"1" * 2000}, feed_max_bytes=100)
    with pytest.raises(ConnectorError):
        c.pull({})
