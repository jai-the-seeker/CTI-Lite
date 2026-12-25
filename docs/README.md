# CTI Lite documentation

| Document | What it covers |
|---|---|
| [Design document](design/cti-lite-design.md) | Architecture with Mermaid diagrams: components, pipeline, data model, connectors, scoring, LogManthan pull, deployment, security, decisions |
| [Setup](setup.md) | Install with Docker Compose or by hand, configuration, keys, feeds, tests |
| [Connecting LogManthan](logmanthan-integration.md) | REST sync, lookup, sightings, webhook nudge and MCP tools, with examples |
| [Connectors](connectors.md) | Every feed connector, its settings, and how to write a new one |

## Conventions

- Design documents live in `docs/design/` as Markdown, with diagrams in Mermaid so GitHub renders them.
- Changes go through a pull request to `dev`, then `dev` is merged to `main` once reviewed.
