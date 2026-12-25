# CTI Lite documentation

| Document | What it covers | Status |
|---|---|---|
| [Design document](design/cti-lite-design.html) | Full architecture: why OpenCTI is heavy, component diagram, ingestion pipeline, STIX 2.1 data model on PostgreSQL, feed connectors, scoring and decay, how LogManthan pulls data over the REST API and MCP server, deployment sizes, security, build phases and decisions | v0.5, under review |

## Viewing the design document

The design document is a single HTML file with clickable diagrams. Download it or open it locally in a browser; every block in the diagrams opens a panel with that component's details. GitHub shows the HTML source rather than rendering it.

## Conventions

- Design documents live in `docs/design/`, one file per design, named after the component.
- A design is changed through a pull request to `dev`, then merged to `main` once reviewed.
