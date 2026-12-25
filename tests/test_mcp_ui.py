import json

from conftest import auth
from cti_lite import ingest
from cti_lite.records import Record

MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def rpc(client, key, method, params=None, id_=1):
    body = {"jsonrpc": "2.0", "id": id_, "method": method}
    if params is not None:
        body["params"] = params
    headers = MCP_HEADERS | ({"MCP-Protocol-Version": "2025-06-18"} if method != "initialize" else {})
    if key:
        headers |= auth(key)
    return client.post("/mcp", headers=headers, json=body)


def init(client, key):
    return rpc(client, key, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                           "clientInfo": {"name": "logmanthan-test", "version": "0"}})


def test_mcp_requires_key(client, keys):
    assert init(client, None).status_code == 401
    assert init(client, keys["readonly"]).status_code == 401  # no mcp:read scope


def test_mcp_tools(client, db, keys, make_source):
    ingest.ingest_records(db, make_source(), [Record("domain", "mcp-bad.example", malware=["Dridex"])])
    db.commit()
    r = init(client, keys["lm"])
    assert r.status_code == 200, r.text
    tools = rpc(client, keys["lm"], "tools/list", {}, 2).json()
    names = {t["name"] for t in tools["result"]["tools"]}
    assert names == {"lookup_observables", "search_intel", "get_entity", "get_actor_profile", "recent_indicators", "report_sighting"}
    call = rpc(client, keys["lm"], "tools/call", {"name": "lookup_observables", "arguments": {"values": ["mcp-bad.example"]}}, 3).json()
    text = call["result"]["content"][0]["text"]
    data = json.loads(text)
    assert data[0]["verdict"] in ("suspicious", "malicious") and data[0]["related"]["malware"] == ["Dridex"]
    sighting = rpc(client, keys["lm"], "tools/call", {"name": "report_sighting",
                                                      "arguments": {"value": "mcp-bad.example", "verdict": "true_positive"}}, 4).json()
    assert json.loads(sighting["result"]["content"][0]["text"])["verdict"] == "true_positive"


def test_ui_login_and_pages(client, db, keys, make_source):
    ingest.ingest_records(db, make_source(), [Record("domain", "ui-bad.example")])
    db.commit()
    r = client.get("/ui/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/ui/login"
    assert client.post("/ui/login", data={"key": keys["lm"]}).status_code == 401  # not an admin key
    r = client.post("/ui/login", data={"key": keys["admin"]}, follow_redirects=False)
    assert r.status_code == 303
    for path in ("/ui/", "/ui/search?q=ui-bad", "/ui/feeds", "/ui/allowlist"):
        page = client.get(path)
        assert page.status_code == 200, path
    assert "ui-bad.example" in client.get("/ui/search?q=ui-bad.example").text
    r = client.post("/ui/allowlist", data={"type": "domain", "value": "Mine.Example", "reason": "ours"}, follow_redirects=False)
    assert r.status_code == 303
    assert "mine.example" in client.get("/ui/allowlist").text
