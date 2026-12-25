# Connecting LogManthan

Each LogManthan deployment gets its own key (`cti-lite keys create --name <deployment>`) and pulls from the hub. Every call sends `Authorization: Bearer <key>` over TLS. All deployments see the same intel; the key only identifies the caller.

## 1. Keep a local copy (sync worker)

First start:

```http
GET /v1/sync/snapshot?min_score=25
```

The answer is a STIX 2.1 bundle (gzip when the client asks for it) with every active indicator scoring at least `min_score`, plus malware, ATT&CK techniques, groups, vulnerabilities and relationships. Save the `X-CTI-Lite-Cursor` header (also in the bundle as `x_cti_lite_cursor`).

Then every 5 minutes:

```http
GET /v1/sync/changes?cursor=<saved cursor>&min_score=25&limit=5000
```

```json
{"cursor": 184220, "next_cursor": 186905, "has_more": false,
 "changes": [
   {"seq": 184221, "action": "upsert", "object": {"type": "indicator", "id": "indicator--…", "x_cti_lite_score": 82}},
   {"seq": 184377, "action": "remove", "id": "indicator--…", "reason": "expired"}]}
```

Apply changes in order: `upsert` replaces the object, `remove` deletes it (expired, allowlisted, revoked, or now below `min_score`). Save `next_cursor`, and call again at once while `has_more` is true. A deployment that was offline just continues from its cursor.

Indicator objects carry `x_cti_lite_score` (0 to 100), `x_cti_lite_verdict` (`malicious` 75+, `suspicious` 50 to 74, `known` 25 to 49), `valid_until` and the STIX `pattern`.

## 2. Look up an alert

```http
POST /v1/lookup
{"observables": [{"value": "203.0.113.10"}, {"value": "bad.example", "type": "domain"}]}
```

Up to 1,000 values per call. The type is detected when left out (ipv4, ipv6, domain, url, md5, sha1, sha256, email, cve). Each result has `verdict`, `score`, `sources`, `first_seen`, `last_seen`, and for indicators `related.malware` and `related.attack_patterns`.

## 3. Send verdicts back

```http
POST /v1/sightings
{"value": "bad.example", "verdict": "true_positive", "alert_ref": "case-1234"}
```

`true_positive` (or `seen`) adds 15 to the score for 7 days. `false_positive` caps the score at 10 for 30 days and proposes the value for the allowlist, which an admin approves on the UI's Allowlist page.

## 4. Webhook nudge (optional)

Create the key with `--webhook-url`. When new data lands, CTI Lite posts:

```json
{"event": "new_data", "latest_seq": 186905}
```

with header `X-CTI-Lite-Signature: sha256=<HMAC-SHA256 of the body with the webhook secret>`. It carries no intel: on receipt, LogManthan calls `/v1/sync/changes` straight away. If a nudge is missed, the 5-minute poll catches up.

Verifying the signature in Python:

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(expected, request.headers["X-CTI-Lite-Signature"])
```

## 5. MCP server for LogManthan's AI agents

Endpoint: `https://<cti-lite host>/mcp` (streamable HTTP, stateless, JSON responses), same Bearer key with the `mcp:read` scope.

| Tool | Arguments | Returns |
|---|---|---|
| `lookup_observables` | `values: list[str]` (up to 50) | Same as `/v1/lookup` |
| `search_intel` | `query`, optional `object_type` | Matching objects |
| `get_entity` | `object_id` | Object with relationships and neighbours |
| `get_actor_profile` | `name` (name or alias) | Aliases, software, techniques, recent indicators |
| `recent_indicators` | optional `since` (ISO time), `observable_type`, `min_score` (default 50) | Newest indicators |
| `report_sighting` | `value`, `verdict`, optional `alert_ref` | Needs `sightings:write` |

Example client configuration for an MCP-capable agent:

```json
{"mcpServers": {"cti-lite": {"type": "http", "url": "https://cti-lite.internal/mcp",
  "headers": {"Authorization": "Bearer ${CTI_LITE_KEY}"}}}}
```

## Other endpoints

- `GET /v1/objects/{id}?depth=1`: one object with its direct neighbours.
- `GET /v1/search?q=…&type=…`: find by name or value.
- `GET /v1/health`: newest cursor and number of active indicators.

Full request and response schemas are in the OpenAPI docs at `/docs`.
