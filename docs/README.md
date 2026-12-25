# CTI Lite documentation

| Document | What it covers | Status |
|---|---|---|
| [Design document](design/cti-lite-design.md) | Full architecture with Mermaid diagrams: why OpenCTI is heavy, components, ingestion pipeline, STIX 2.1 data model on PostgreSQL, feed connectors, scoring and decay, how LogManthan pulls data over the REST API and MCP server, deployment, security, build phases and decisions | v0.5, under review |

## Conventions

- Design documents live in `docs/design/` as Markdown, with diagrams in Mermaid so GitHub renders them.
- A design is changed through a pull request to `dev`, then merged to `main` once reviewed.
