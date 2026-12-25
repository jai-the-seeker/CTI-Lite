# CTI Lite

A lightweight threat intelligence hub. It pulls intel directly from feeds with its own connectors, stores it as STIX 2.1 in PostgreSQL, scores it from 0 to 100, and serves it to LogManthan over a REST API and an MCP server.

- **One app plus PostgreSQL.** No Elasticsearch, RabbitMQ, Redis or MinIO; the job queue, search and change log all live in PostgreSQL.
- **Feeds:** abuse.ch (ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker), CISA KEV, MITRE ATT&CK, AlienVault OTX, MISP feeds, TAXII 2.1 collections, plain blocklists, and uploads.
- **Pipeline:** normalize to STIX 2.1, drop known-good values, merge sources, score with decay, record every change.
- **For LogManthan:** snapshot plus cursor-based sync, bulk lookup, sightings back, a signed webhook nudge, and MCP tools for AI agents. One revocable key per LogManthan deployment.
- **Small UI** at `/ui/`: dashboard, search, object page, feeds and allowlist.

## Quick start

```bash
cp .env.example .env              # set POSTGRES_PASSWORD, and feed keys if you have them
docker compose up -d --build
docker compose exec app cti-lite sources seed
docker compose exec app cti-lite keys create --name admin --scopes admin
docker compose exec app cti-lite keys create --name logmanthan-prod-1
```

Then open `http://127.0.0.1:8000/ui/` and sign in with the admin key. API docs are at `/docs`.

## Documentation

- [Design document](docs/design/cti-lite-design.md): the full architecture, with diagrams
- [Setup](docs/setup.md)
- [Connecting LogManthan](docs/logmanthan-integration.md)
- [Connectors](docs/connectors.md)

## Layout

```text
src/cti_lite/
  connectors/     one plugin per feed
  ingest.py       normalize, allowlist, merge, score, events
  scoring.py      0-100 score and decay
  services.py     lookup, sync, search, sightings (shared by REST, MCP, UI)
  api/            REST API (LogManthan and admin)
  mcp_server.py   MCP server at /mcp
  ui/             small web UI
  worker.py       scheduler, job queue worker, webhook nudges
  cli.py          cti-lite command
tests/            pytest suite (needs PostgreSQL)
```

## Branches

- `main`: stable, reviewed code
- `dev`: ongoing development; changes reach `main` through a reviewed pull request

No licence has been chosen yet.
