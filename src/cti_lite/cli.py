"""Command line: database setup, keys, feeds, server and worker."""

from __future__ import annotations

import json
import logging

import typer
from sqlalchemy import select

from .config import get_settings
from .db import init_db, session_scope

app = typer.Typer(help="CTI Lite: lightweight threat intelligence hub for LogManthan", no_args_is_help=True)
keys_app = typer.Typer(help="API keys, one per LogManthan deployment", no_args_is_help=True)
sources_app = typer.Typer(help="Feeds", no_args_is_help=True)
app.add_typer(keys_app, name="keys")
app.add_typer(sources_app, name="sources")


@app.command("init-db")
def init_db_cmd():
    """Create tables and indexes (safe to run again)."""
    init_db()
    typer.echo("database ready")


@app.command()
def serve(host: str = "0.0.0.0", port: int = 8000, workers: int = 1, with_worker: bool = typer.Option(
        False, help="Also run the feed worker in this process (small install)")):
    """Run the REST API, MCP server and UI."""
    import threading

    import uvicorn

    init_db()
    if with_worker:
        from .worker import run_forever

        threading.Thread(target=run_forever, daemon=True, name="cti-lite-worker").start()
    uvicorn.run("cti_lite.main:app", host=host, port=port, workers=workers, proxy_headers=True)


@app.command()
def worker():
    """Run the feed scheduler and job worker."""
    from .worker import run_forever

    logging.basicConfig(level=get_settings().log_level.upper(), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    init_db()
    run_forever()


@keys_app.command("create")
def keys_create(name: str = typer.Option(..., help="e.g. logmanthan-prod-1"),
                scopes: str = typer.Option("sync:read,lookup:read,mcp:read,sightings:write"),
                tlp_max: str = typer.Option("amber", help="highest TLP this key may read"),
                ip_allowlist: str = typer.Option("", help="comma separated CIDRs; empty allows any"),
                webhook_url: str = typer.Option("", help="LogManthan URL to nudge when new data lands")):
    """Create a key. The key is shown once; store it in LogManthan's secrets."""
    from .auth import create_key

    with session_scope() as s:
        key, raw = create_key(s, name, [x.strip() for x in scopes.split(",") if x.strip()], tlp_max,
                              [x.strip() for x in ip_allowlist.split(",") if x.strip()], webhook_url or None)
        typer.echo(f"name:   {key.name}\nscopes: {', '.join(key.scopes)}\nkey:    {raw}")
        if key.webhook_secret:
            typer.echo(f"webhook secret (HMAC-SHA256): {key.webhook_secret}")
        typer.echo("Save the key now; it cannot be shown again.")


@keys_app.command("list")
def keys_list():
    from .models import ApiKey

    with session_scope() as s:
        for k in s.scalars(select(ApiKey).order_by(ApiKey.id)).all():
            state = "revoked" if k.revoked_at else "active"
            typer.echo(f"{k.id:>3}  {k.name:<30} {k.prefix}…  {state:<8} {','.join(k.scopes)}  last used {k.last_used_at or '-'}")


@keys_app.command("revoke")
def keys_revoke(name: str):
    from .models import ApiKey
    from .stix import now_utc

    with session_scope() as s:
        k = s.scalars(select(ApiKey).where(ApiKey.name == name)).first()
        if k is None:
            raise typer.BadParameter(f"no key named {name}")
        k.revoked_at = now_utc()
        typer.echo(f"revoked {name}")


@sources_app.command("seed")
def sources_seed():
    """Add the default feeds (abuse.ch, CISA KEV, MITRE ATT&CK, OTX)."""
    from .sources import seed_default_sources

    with session_scope() as s:
        for name in seed_default_sources(s, get_settings()) or ["nothing new"]:
            typer.echo(name)


@sources_app.command("list")
def sources_list():
    from .models import Source

    with session_scope() as s:
        for src in s.scalars(select(Source).order_by(Source.name)).all():
            typer.echo(f"{src.id:>3}  {src.name:<28} {src.kind:<14} {'on ' if src.enabled else 'off'}  "
                       f"last ok {src.last_success_at or '-'}  {src.last_error or ''}")


@sources_app.command("add")
def sources_add(name: str, kind: str, config: str = typer.Option("{}", help="JSON"), reliability: str = "C",
                confidence: int = 50, tlp: str = "clear", interval: int = 60):
    """Add a feed, e.g. a blocklist: sources add my-list blocklist --config '{"url": "https://..."}'"""
    from .connectors import registry
    from .models import Source
    from .stix import normalize_tlp

    if kind not in registry:
        raise typer.BadParameter(f"unknown kind; choose from {', '.join(sorted(registry))}")
    with session_scope() as s:
        s.add(Source(name=name, kind=kind, config=json.loads(config), reliability=reliability.upper(),
                     default_confidence=confidence, default_tlp=normalize_tlp(tlp), interval_minutes=interval))
    typer.echo(f"added {name}")


@sources_app.command("run")
def sources_run(name: str):
    """Pull one feed now, in this process."""
    from .models import Source
    from .worker import run_source

    with session_scope() as s:
        src = s.scalars(select(Source).where(Source.name == name)).first()
        if src is None:
            raise typer.BadParameter(f"no feed named {name}")
        from .connectors import ConnectorError

        try:
            typer.echo(json.dumps(run_source(s, src, get_settings()), indent=2, default=str))
        except ConnectorError as exc:
            src.last_error = str(exc)[:1000]
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(1)


@app.command()
def decay():
    """Recompute every indicator score now (normally nightly)."""
    from .ingest import decay_all

    with session_scope() as s:
        typer.echo(json.dumps(decay_all(s)))


if __name__ == "__main__":
    app()
