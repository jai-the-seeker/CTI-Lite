# CTI Lite: design document

**Version:** 0.5 · **Status:** under review · **Owner:** DeepTrustxAI

CTI Lite is a lightweight threat intelligence hub. It pulls intel directly from outside feeds with its own connectors, cleans it into STIX 2.1, scores it, stores it once in PostgreSQL, and serves it to LogManthan over a REST API and an MCP server.

One application and one PostgreSQL database do the core job that OpenCTI does with five backing services, on a small server.

| | OpenCTI | CTI Lite (design target) |
|---|---|---|
| RAM | 32 GB minimum, 64 GB for production (Filigran's current install guide) | about 2 GB for the standard install |
| Backing services | Elasticsearch or OpenSearch, RabbitMQ, Redis, S3 storage, workers | PostgreSQL only |
| Data format | STIX 2.1 | STIX 2.1 inside; REST and MCP out to LogManthan |

The CTI Lite figures are design targets, to be proven in the Phase 1 benchmark.

> An HTML version of an earlier draft with clickable diagrams is kept in [`cti-lite-design.html`](cti-lite-design.html). This Markdown file is the primary design document.

## Contents

1. [Architecture](#1-architecture)
2. [Why OpenCTI is heavy](#2-why-opencti-is-heavy)
3. [Ingestion pipeline](#3-ingestion-pipeline)
4. [Data model](#4-data-model)
5. [Feed connectors](#5-feed-connectors)
6. [Scoring and decay](#6-scoring-and-decay)
7. [How LogManthan pulls data](#7-how-logmanthan-pulls-data)
8. [Scope: keep, drop, later](#8-scope-keep-drop-later)
9. [Deployment](#9-deployment)
10. [Security](#10-security)
11. [Build phases](#11-build-phases)
12. [Decisions](#12-decisions)
13. [Sources](#13-sources)

## 1. Architecture

CTI Lite is one central hub. It pulls intel from outside sources on a schedule, cleans it into STIX, stores it once, and every LogManthan deployment pulls from it. There are no tenants and no per-customer data.

```mermaid
flowchart TB
  subgraph SRC["Sources"]
    direction LR
    S1["Open feeds<br/>abuse.ch, OTX, CISA KEV"]
    S2["MISP feeds"]
    S3["TAXII 2.1 feeds<br/>ISACs, vendors"]
    S4["MITRE ATT&CK"]
    S5["Plain blocklists"]
    S6["Analyst upload<br/>STIX, CSV"]
  end
  subgraph ING["Ingestion"]
    direction LR
    C1["Connector runtime<br/>plugins, cursors, rate limits"]
    C2["Job queue<br/>PostgreSQL, SKIP LOCKED"]
  end
  subgraph PROC["Processing"]
    direction LR
    P1["Normalize to STIX 2.1"] --> P2["Warninglist filter"] --> P3["Dedup and merge"] --> P4["Enrichment<br/>optional"] --> P5["Score and decay"]
  end
  subgraph STORE["Storage"]
    direction LR
    D1[("PostgreSQL<br/>STIX JSONB, indexes")]
    D2[("Event log<br/>change cursor")]
    D3[("File store<br/>local disk")]
  end
  subgraph SERVE["Serving"]
    direction LR
    A1["REST sync API<br/>snapshot + changes"]
    A2["Lookup API"]
    A3["MCP server"]
    A4["Webhook nudge"]
    A5["Small web UI"]
  end
  subgraph LM["LogManthan deployments"]
    direction LR
    L1["Sync worker"]
    L2["Alert enrichment"]
    L3["AI agents"]
  end
  SRC -->|pulled on a schedule| ING
  ING -->|parsed records as jobs| PROC
  PROC -->|upserts + change events| STORE
  STORE --> SERVE
  A1 --> L1
  A2 --> L2
  A3 --> L3
  A4 -.->|new data, pull now| L1
  LM -.->|sightings and verdicts| A2
```

### Components

| Layer | Component | What it does |
|---|---|---|
| Ingestion | Connector runtime | Runs every connector as an in-process plugin, not a separate container. Keeps a cursor per feed, retries with backoff, honours rate limits, reports feed health. |
| Ingestion | Job queue | A `jobs` table claimed with `SELECT ... FOR UPDATE SKIP LOCKED`. Replaces RabbitMQ. |
| Processing | Normalizer | Turns parsed records into valid STIX 2.1. Canonicalises values (lowercase domains, refang `hxxp` and `[.]`), uses deterministic IDs so the same IP from two feeds becomes one object, adds TLP marking and source. |
| Processing | Warninglist filter | Marks known-good values (popular domains, private ranges, public resolvers, our own assets) so they are never exported as block grade. |
| Processing | Dedup and merge | Upserts: adds the source to provenance, updates `last_seen`, unions labels, keeps the highest confidence. |
| Processing | Enrichment | Optional, off by default. Local ASN and country lookup; paid services only if keys are given. Rate limited and cached. |
| Processing | Scoring and decay | 0 to 100 score from source reliability, confidence, corroboration, sightings and age. Nightly decay sets `valid_until`. |
| Storage | PostgreSQL | STIX objects in JSONB with GIN indexes, observable index, trigram search, relationship edge table. Replaces Elasticsearch. |
| Storage | Event log | Append-only change log with an increasing sequence number. The sync cursor. Replaces Redis streams. |
| Storage | File store | Raw feed snapshots and uploads on a local volume. Replaces MinIO. |
| Serving | REST API | Sync (snapshot and changes), bulk lookup, object and search, sightings. FastAPI with OpenAPI docs. |
| Serving | MCP server | Model Context Protocol tools for LogManthan's AI agents, at `/mcp`. |
| Serving | Webhook nudge | Signed webhook that only says "new data up to sequence N"; LogManthan then pulls. |
| Serving | Small web UI | Search, object page with relationships, feed health, allowlist editing. |

## 2. Why OpenCTI is heavy

Filigran's architecture page lists a Node.js platform, Python workers and connectors, plus Elasticsearch or OpenSearch, RabbitMQ, Redis and S3 storage. Their current Docker install guide asks for at least 32 GB of RAM (64 GB for production) and 50 GB of disk for the stack it ships, and gives Elasticsearch a 4 GB heap by default. Each heavy part maps to something lighter.

```mermaid
flowchart LR
  ES["Elasticsearch / OpenSearch"] --> PG1["PostgreSQL JSONB + GIN + pg_trgm"]
  RMQ["RabbitMQ"] --> PG2["jobs table + SKIP LOCKED"]
  RED["Redis streams"] --> PG3["events table + LISTEN/NOTIFY"]
  S3["S3 / MinIO"] --> DISK["Local disk volume"]
  WK["One container per connector"] --> ONE["One worker, connectors as plugins"]
  GQL["Node.js platform + GraphQL"] --> API["FastAPI REST + MCP, small UI"]
```

| OpenCTI part | What it does there | Why it costs | CTI Lite replacement |
|---|---|---|---|
| Elasticsearch / OpenSearch | Knowledge base and search indices | JVM with a multi-GB heap, kernel tuning, disk hungry | PostgreSQL JSONB with GIN and trigram indexes |
| RabbitMQ | Queues between platform, workers, connectors | Another broker to run, monitor and back up | Jobs table with `SKIP LOCKED` |
| Redis | Live streams, locks, sessions, job progress | Keeps streams in memory | Events table, `LISTEN/NOTIFY`, advisory locks |
| S3 (MinIO / RustFS) | Uploads, imports, exports | Another service and volume | Local disk volume |
| Workers + one container per connector | Write queued data, run each integration | Many processes each with its own memory | One worker process running all connectors |
| Node.js platform with GraphQL | UI, API, background managers | Large app built for analyst workflows | FastAPI REST API + MCP server, small UI |

**Alternatives looked at.** MISP is mature but event-centric with its own data model and stack, so it is used as a source rather than the core. Commercial "TIP lite" products are closed and paid and don't let DeepTrustxAI own the scoring and AI integration. OpenCTI with trimmed settings still needs every data service.

## 3. Ingestion pipeline

A connector only fetches and parses. Everything after that is shared code, so a new feed is a small plugin, not a new service.

```mermaid
flowchart LR
  F1["1 Fetch<br/>with cursor"] --> F2["2 Parse<br/>feed format"] --> F3["3 Normalize<br/>STIX 2.1"] --> F4["4 Filter<br/>warninglists"] --> F5["5 Merge<br/>dedup, provenance"] --> F6["6 Enrich<br/>optional"] --> F7["7 Score<br/>reliability, decay"] --> F8["8 Store<br/>upsert + event"] --> F9["9 Serve<br/>REST, MCP, nudge"]
```

## 4. Data model

STIX 2.1 is the internal language. Each STIX object is stored whole as JSONB, with a few columns pulled out for fast lookup. Observables have their own index table so a lookup is one indexed read.

```mermaid
erDiagram
  OBJECTS ||--o{ OBSERVABLES : "indexed by"
  OBJECTS ||--o{ RELATIONSHIPS : "source or target"
  OBJECTS ||--o{ PROVENANCE : "reported by"
  SOURCES ||--o{ PROVENANCE : "reports"
  OBJECTS ||--o{ SIGHTINGS : "seen in"
  OBJECTS ||--o{ EVENTS : "changes"
  API_KEYS ||--o{ SIGHTINGS : "reported by"
  OBJECTS {
    text id PK
    text type
    text tlp
    int score
    timestamptz valid_until
    jsonb data
  }
  OBSERVABLES {
    text type
    text value_norm
    text object_id FK
  }
  RELATIONSHIPS {
    text id PK
    text source_ref
    text relationship_type
    text target_ref
  }
  PROVENANCE {
    text object_id FK
    int source_id FK
    timestamptz first_seen
    timestamptz last_seen
    int confidence
  }
  SOURCES {
    int id PK
    text name
    text kind
    text reliability
    jsonb cursor
  }
  SIGHTINGS {
    bigint id PK
    text object_id FK
    text verdict
    int count
  }
  EVENTS {
    bigint seq PK
    text object_id
    text action
  }
  JOBS {
    bigint id PK
    text kind
    jsonb payload
    int attempts
  }
  API_KEYS {
    int id PK
    text name
    text key_hash
    text scopes
  }
```

**STIX object types kept:** indicator, observables (ipv4-addr, ipv6-addr, domain-name, url, file hashes, email-addr), malware, threat-actor, intrusion-set, campaign, attack-pattern (MITRE ATT&CK), vulnerability (CVE), tool, report, relationship, sighting, identity (sources), marking-definition (TLP 2.0).

## 5. Feed connectors

Nothing sits in between: no OpenCTI, no MISP server of ours, no other platform. Each feed gets a small CTI Lite connector that calls the feed's own API or downloads its file, as a plugin inside one runtime with its own schedule, cursor and rate limit. Adding a feed means writing one plugin. Feed terms differ, and some free feeds limit commercial use, so each feed's terms need a check before its data is used in DeepTrustxAI deployments.

| Connector | What it brings | Access | Pull every | Phase |
|---|---|---|---|---|
| abuse.ch ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker | IOCs with malware families, C2 servers, malicious URLs, hashes | Free Auth-Key from abuse.ch | 15 to 60 min | 1 |
| CISA KEV | Known exploited CVEs | Open JSON | 24 h | 1 |
| MITRE ATT&CK | Techniques, groups, software | Open STIX bundles | Weekly | 1 |
| STIX / CSV upload | Analyst and partner files | API key | On demand | 1 |
| Plain blocklists | Any CSV or text list of IPs, domains or URLs at a web address | Usually open | 1 to 24 h | 1 |
| TAXII 2.1 client | Feeds that ISACs or vendors publish over TAXII | Per server | 1 h | 2 |
| MISP feeds | Public or partner MISP feeds | Open feed or key | 30 min | 2 |
| AlienVault OTX | Community pulses | Free API key | 1 h | 2 |
| Reports and RSS | Advisories and vendor blogs | Open | 1 to 6 h | 3 |

## 6. Scoring and decay

One score from 0 to 100 decides what LogManthan sees.

```text
base   = 0.6 × R + 0.4 × C
         R = source reliability (Admiralty A..F → 100, 80, 60, 40, 20; unknown 50)
         C = STIX confidence from the source (default 50)
corrob = +10 per extra independent source (max +20)
seen   = +15 if sighted by LogManthan in the last 7 days
decay  = 0.5 ^ (days since last_seen ÷ half_life)
score  = clamp(0..100, base × decay + corrob + seen)
false positive reported → score capped at 10, value sent to allowlist review
```

| Score | Meaning | Where it goes |
|---|---|---|
| 75 to 100 | Block grade | Pushed to LogManthan at once, marked as block candidates |
| 50 to 74 | Alert grade | LogManthan detection matching and agent context |
| 25 to 49 | Context only | Lookup answers, never alerts |
| 0 to 24 | Expired | Kept for history, not served in sync |

**Default half-life:** IPv4 / IPv6 14 days · URL 30 days · domain 60 days · file hash 365 days · CVE (KEV), techniques and actors do not decay. Each source and type can override these.

## 7. How LogManthan pulls data

REST for sync and lookups, MCP for agents. Every LogManthan deployment keeps its own copy of the intel and asks the hub for more when it needs it. Only LogManthan pulls; nothing outside sends data in, and a public API is a later design choice.

```mermaid
sequenceDiagram
  autonumber
  participant LM as LogManthan deployment
  participant API as CTI Lite REST API
  participant MCP as CTI Lite MCP server
  LM->>API: GET /v1/sync/snapshot (first start)
  API-->>LM: full intel + cursor
  loop every 5 minutes
    LM->>API: GET /v1/sync/changes?cursor=N
    API-->>LM: upserts, removals, next_cursor
  end
  API--)LM: webhook nudge: new data up to seq M
  LM->>API: GET /v1/sync/changes?cursor=N
  LM->>API: POST /v1/lookup (observables from an alert)
  API-->>LM: verdict, score, sources, malware, ATT&CK
  LM->>MCP: tool call lookup_observables / get_actor_profile
  MCP-->>LM: short JSON answer
  LM->>API: POST /v1/sightings (true or false positive)
```

### REST API

Every call sends `Authorization: Bearer <key of this LogManthan deployment>` over TLS.

| Endpoint | What LogManthan uses it for | Scope |
|---|---|---|
| `GET /v1/sync/snapshot` | First load: the full current intel as gzipped STIX, plus the cursor at that moment | `sync:read` |
| `GET /v1/sync/changes?cursor=` | Everything added, changed or removed since the cursor, 5,000 per page | `sync:read` |
| `POST /v1/lookup` | Verdict and context for up to 1,000 observables from one alert | `lookup:read` |
| `GET /v1/objects/{id}?depth=1` | An actor, malware or indicator with its direct neighbours | `lookup:read` |
| `GET /v1/search?q=` | Find by name, value or tag | `lookup:read` |
| `POST /v1/sightings` | Report that an indicator matched, with the verdict | `sightings:write` |
| `GET /v1/health` | Hub status and newest cursor | any key |

Example (sample values):

```http
GET /v1/sync/changes?cursor=184220&min_score=25&limit=5000
Authorization: Bearer <key>

200 OK
{"next_cursor": 186905, "has_more": false,
 "changes": [
   {"seq": 184221, "action": "upsert", "object": {"type": "indicator", "id": "indicator--...", "score": 82}},
   {"seq": 184377, "action": "remove", "id": "indicator--...", "reason": "expired"}]}
```

LogManthan saves `next_cursor` and repeats the call while `has_more` is true.

### MCP server

Served by the same app at `/mcp` over streamable HTTP, with the same key. Read-only except `report_sighting`. Answers are short JSON with score, sources and TLP, capped at 50 items.

| Tool | What an agent gets |
|---|---|
| `lookup_observables` | Verdict, score, sources, malware and ATT&CK techniques for a list of values |
| `search_intel` | Matching actors, malware, campaigns or indicators for a text query |
| `get_entity` | One object with its relationships |
| `get_actor_profile` | A short profile of a group: aliases, malware, techniques, recent indicators |
| `recent_indicators` | New indicators since a time, filtered by type and minimum score |
| `report_sighting` | Send back that a value was seen in a case, with the verdict |

### Settled choices

- **REST for bulk, MCP for agents.** The sync worker and alert enrichment move many records; agents plug into LLM tool calling.
- **Pull, not push.** LogManthan pulls with a cursor every 5 minutes. The webhook only nudges it to pull sooner, so a missed webhook loses nothing.
- **One key per deployment.** Same key for REST and MCP, with scopes, rate limit and optional IP allowlist; revoking one deployment never touches the others. Keys are stored hashed.
- **Same intel for every deployment.** No tenants; the key only identifies the caller for audit.

## 8. Scope: keep, drop, later

| Keep | Drop | Later, if needed |
|---|---|---|
| STIX 2.1 data model and relationships | GraphQL API and the large analyst UI | Public API or outside data contributions |
| Own connectors per feed | Cases and investigations workbench (LogManthan has its own) | TAXII 2.1 server for other tools |
| TAXII 2.1 client for feeds that use it | Custom dashboards and widgets | Relationship graph explorer |
| MITRE ATT&CK mapping | Playbook and automation engine | Single sign-on with OIDC |
| Scoring, decay and expiry | Organisation sharing and fine-grained RBAC | Firewall and EDR block lists |
| Sightings from LogManthan | Full-text indexing of every uploaded file | Clustering for very high volume |
| TLP markings on every object | One container per connector | LLM summaries of actors and campaigns |
| Change log with cursors | Multi-tenancy | OpenSearch for large report archives |
| REST API and MCP server for LogManthan | Connectors for other SIEM and SOAR tools | |

## 9. Deployment

PostgreSQL is the only database. A small install runs the worker inside the app; the standard install gives the worker its own container.

| Mode | Containers | CPU / RAM target | Disk | Rough capacity target |
|---|---|---|---|---|
| Small | 2 (app with built-in worker, PostgreSQL) | 1 to 2 vCPU / 1 to 1.5 GB | 10 GB | 2 to 5M observables, lab or demo |
| Standard | 3 (app, worker, PostgreSQL) | 2 vCPU / 2 to 4 GB | 20 to 50 GB | 10 to 20M observables, central hub |
| Grown | more workers, PostgreSQL replica | 4+ vCPU / 8 GB | 100 GB+ | partitioned tables |

```mermaid
flowchart LR
  LMs["LogManthan deployments"] -->|HTTPS| PX["Reverse proxy<br/>TLS"]
  PX --> APP["app<br/>REST, MCP, UI, scheduler"]
  APP --> DB[("PostgreSQL")]
  WK["worker<br/>connectors, scoring"] --> DB
  WK -->|HTTPS| FEEDS["Feed APIs"]
```

## 10. Security

- **Access:** API keys with scopes (`sync:read`, `lookup:read`, `mcp:read`, `sightings:write`, `admin`), one per LogManthan deployment, stored hashed, revocable, optional IP allowlist.
- **TLP everywhere:** every object carries a TLP 2.0 marking; REST, sync and MCP answers filter by the key's TLP ceiling.
- **Safe parsing:** size limits on feeds and uploads; STIX validated before storing; nothing from a feed is ever executed.
- **Secrets:** feed keys from environment variables or a mounted secrets file, never in the database, logs or repository.
- **Network:** outbound only to configured feed hosts; inbound only through the reverse proxy; database not exposed.
- **Audit and integrity:** audit log of writes and key use; webhooks signed with HMAC-SHA256; nightly backups.
- **Poisoning defence:** warninglists, source reliability and corroboration stop one bad feed from flagging well-known services; block grade needs score 75+.
- **Feed terms:** each source records its licence and use terms.

## 11. Build phases

| Phase | Scope | Done when |
|---|---|---|
| 1. Core hub | Schema, normalizer, dedup, warninglists, scoring; abuse.ch, CISA KEV, ATT&CK, blocklists, upload; REST sync and lookup | LogManthan can sync and look up IOCs |
| 2. More feeds and nudges | TAXII client, MISP feeds, OTX; webhook nudges, decay job, TLP enforcement | LogManthan syncs in near real time |
| 3. AI-native | MCP server, sightings loop, enrichment, report ingestion, small UI | Agents query and teach the hub |
| 4. Hardening | Backups, migrations, load test, security review, packaging | Ready for DeepTrustxAI deployments |

## 12. Decisions

| Decision | Status | Choice |
|---|---|---|
| Language and stack | Settled | Python 3.12 with FastAPI. The STIX, TAXII and MISP libraries are Python, so connectors are short; the extra RAM against Go is a few hundred MB, inside the 2 GB target. |
| Database | Settled | PostgreSQL only, no SQLite. It does the store, search, job queue and change stream on its own. |
| First feeds | Settled | Phase 1: abuse.ch, CISA KEV, MITRE ATT&CK, blocklists and STIX upload. Phase 2: OTX, MISP feeds and TAXII. |
| How LogManthan pulls data | Settled | REST API for the local copy and lookups; MCP server for AI agents; one key per deployment. |
| Consumers | Settled | LogManthan only. No Wazuh, Elastic, Splunk, Sentinel or other SIEM/SOAR connectors. |
| UI scope | Settled | A small UI: search, object page, feed health, allowlist. LogManthan stays the main screen. |
| Retention | Settled | Keep expired indicators for one year, then delete. |
| Open source or not | **Open, for Jai** | If CTI Lite is released as open source, the suggested licence is Apache-2.0. |

## 13. Sources

Checked on Dec 25, 2026:

- [OpenCTI architecture (Filigran docs)](https://filigran.io/docs/opencti/concepts/architecture/)
- [Filigran Docker Compose install guide](https://filigran.io/docs/deploy/install/docker-compose/)
- [ThreatFox API (Auth-Key requirement)](https://threatfox.abuse.ch/api/)
- [TAXII 2.1 specification](https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html)
