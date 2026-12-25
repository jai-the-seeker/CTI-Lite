# Setup

CTI Lite runs as one app, one worker and PostgreSQL. PostgreSQL is the only database.

## With Docker Compose (standard install)

```bash
cp .env.example .env          # set POSTGRES_PASSWORD and any feed keys
docker compose up -d --build
docker compose exec app cti-lite sources seed
docker compose exec app cti-lite keys create --name admin --scopes admin
docker compose exec app cti-lite keys create --name logmanthan-prod-1
```

- The app listens on `127.0.0.1:8000`. Put a TLS reverse proxy (for example Caddy or nginx) in front of it before LogManthan deployments connect.
- Open the UI at `/ui/` and sign in with the admin key. API docs are at `/docs`.
- `cti-lite keys create` prints the key once. Store it in that LogManthan deployment's secrets.
- The small install: delete the `worker` service from `docker-compose.yml` and add `--with-worker` to the app command.

## Without Docker

Needs Python 3.12+ and PostgreSQL 16+ with the `pg_trgm` extension available (it ships with PostgreSQL).

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
export CTI_DATABASE_URL=postgresql+psycopg://cti:secret@localhost:5432/cti
cti-lite init-db
cti-lite sources seed
cti-lite keys create --name admin --scopes admin
cti-lite serve --port 8000        # API, MCP server, UI
cti-lite worker                   # in a second shell: feeds, scoring, webhook nudges
```

## Configuration

All settings come from environment variables (or `.env`).

| Variable | Default | Meaning |
|---|---|---|
| `CTI_DATABASE_URL` | `postgresql+psycopg://cti:cti@localhost:5432/cti` | PostgreSQL connection |
| `CTI_ABUSECH_AUTH_KEY` | empty | abuse.ch Auth-Key for ThreatFox, URLhaus and MalwareBazaar |
| `CTI_OTX_API_KEY` | empty | AlienVault OTX API key |
| `CTI_MCP_ALLOWED_HOSTS` | empty | Comma separated Host values for `/mcp`; empty turns the DNS-rebinding check off (every call still needs a key) |
| `CTI_SECURE_COOKIES` | `true` | UI cookie only over HTTPS; set `false` for local HTTP testing |
| `CTI_RATE_LIMIT_PER_MINUTE` | `1200` | Requests per key per minute, per app process |
| `CTI_FEED_MAX_BYTES` | `209715200` | Largest feed download accepted |
| `CTI_DECAY_INTERVAL_HOURS` | `24` | How often scores are recomputed for age |
| `CTI_LOG_LEVEL` | `INFO` | Log level |

## Feeds

```bash
cti-lite sources list
cti-lite sources run cisa-kev                      # pull one feed now
cti-lite sources add my-list blocklist --config '{"url": "https://example.org/ips.txt"}' --reliability C
```

Feeds that need a key are added switched off. After setting the key, turn them on in the UI (Feeds page) or with `PATCH /v1/admin/sources/{id}`. See [connectors.md](connectors.md) for every connector and its settings.

## Keys

```bash
cti-lite keys create --name logmanthan-prod-1 --ip-allowlist 10.20.0.0/16 \
  --webhook-url https://logmanthan-prod-1.internal/hooks/cti-lite
cti-lite keys list
cti-lite keys revoke logmanthan-prod-1
```

Scopes: `sync:read`, `lookup:read`, `mcp:read`, `sightings:write`, `admin`. A LogManthan key gets the first four by default. `--tlp-max` (default `amber`) caps what the key can read.

## Tests

```bash
export CTI_TEST_DATABASE_URL=postgresql+psycopg://cti:cti@localhost:5432/cti_test   # wiped by the tests
pytest -q
```

The GitHub Actions workflow in `.github/workflows/tests.yml` runs the same tests against PostgreSQL 16.

## Backups

Everything lives in PostgreSQL. Back it up with `pg_dump` on a schedule; there is no other state to save.
