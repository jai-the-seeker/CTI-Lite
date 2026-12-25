"""MCP server for LogManthan's AI agents, served by the same app at /mcp (streamable HTTP)."""

from __future__ import annotations

import json
from datetime import datetime

import anyio.to_thread
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp, Receive, Scope, Send

from . import services, stix
from .auth import Caller, caller_from_raw, rate_limiter
from .config import get_settings
from .db import session_factory

MAX_ITEMS = 50

mcp = MCPServer(
    name="cti-lite",
    instructions=("Threat intelligence from CTI Lite. Use lookup_observables to check IPs, domains, URLs, hashes or "
                  "CVEs from an alert; get_actor_profile and search_intel for context; report_sighting to send back a "
                  "verdict. Scores run 0-100: 75+ malicious, 50-74 suspicious, 25-49 known context."),
)


def _caller(ctx: Context) -> Caller:
    headers = ctx.headers or {}
    auth = headers.get("authorization", "")
    raw = auth[7:].strip() if auth.lower().startswith("bearer ") else None
    request = getattr(ctx.request_context, "request", None)
    client = getattr(request, "client", None)
    caller = caller_from_raw(raw, client.host if client else None)
    if caller is None or not caller.has("mcp:read"):
        raise PermissionError("missing, invalid or revoked API key, or the key lacks the mcp:read scope")
    return caller


async def _run(fn, *args, **kwargs):
    def call():
        session = session_factory()()
        try:
            return fn(session, *args, **kwargs)
        finally:
            session.close()

    return await anyio.to_thread.run_sync(call)


@mcp.tool(description="Check up to 50 IPs, domains, URLs, file hashes, emails or CVE ids. Returns verdict, score, "
                      "sources, linked malware and ATT&CK techniques.")
async def lookup_observables(values: list[str], ctx: Context) -> str:
    caller = _caller(ctx)
    res = await _run(services.lookup, caller, [{"value": v} for v in values[:MAX_ITEMS]])
    return json.dumps(res, default=str)


@mcp.tool(description="Search threat actors, malware, techniques, vulnerabilities and indicators by name or value.")
async def search_intel(query: str, ctx: Context, object_type: str | None = None) -> str:
    caller = _caller(ctx)
    return json.dumps(await _run(services.search, caller, query, object_type, MAX_ITEMS), default=str)


@mcp.tool(description="Get one object by STIX id with its direct relationships and neighbours.")
async def get_entity(object_id: str, ctx: Context) -> str:
    caller = _caller(ctx)
    try:
        ent = await _run(services.get_entity, caller, object_id, 1)
    except services.NotFound:
        return json.dumps({"error": "not found"})
    ent["relationships"] = ent["relationships"][:MAX_ITEMS]
    ent["neighbours"] = ent["neighbours"][:MAX_ITEMS]
    return json.dumps(ent, default=str)


@mcp.tool(description="Short profile of a threat group by name or alias: aliases, software, techniques, recent indicators.")
async def get_actor_profile(name: str, ctx: Context) -> str:
    caller = _caller(ctx)
    try:
        return json.dumps(await _run(services.actor_profile, caller, name, MAX_ITEMS), default=str)
    except services.NotFound:
        return json.dumps({"error": f"no actor named {name!r}"})


@mcp.tool(description="New indicators since an ISO time (default: all recent), filtered by type and minimum score.")
async def recent_indicators(ctx: Context, since: str | None = None, observable_type: str | None = None,
                            min_score: int = 50) -> str:
    caller = _caller(ctx)
    since_dt: datetime | None = stix.parse_ts(since) if since else None
    return json.dumps(await _run(services.recent_indicators, caller, since_dt, observable_type, min_score, MAX_ITEMS),
                      default=str)


@mcp.tool(description="Report that a value was seen in a LogManthan case. verdict: true_positive, false_positive or seen.")
async def report_sighting(value: str, verdict: str, ctx: Context, alert_ref: str | None = None) -> str:
    caller = _caller(ctx)
    if not caller.has("sightings:write"):
        return json.dumps({"error": "this key lacks the sightings:write scope"})
    try:
        res = await _run(services.record_sighting, caller, value=value, verdict=verdict, alert_ref=alert_ref)
    except services.NotFound:
        return json.dumps({"error": "value not known to CTI Lite"})
    except ValueError as exc:
        return json.dumps({"error": str(exc)})
    return json.dumps(res, default=str)


class BearerGuard:
    """Rejects MCP requests without a valid key before they reach the MCP transport."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        auth = headers.get("authorization", "")
        raw = auth[7:].strip() if auth.lower().startswith("bearer ") else None
        client = scope.get("client")
        caller = await anyio.to_thread.run_sync(caller_from_raw, raw, client[0] if client else None)
        if caller is None or not caller.has("mcp:read"):
            await _deny(send, 401, "missing, invalid or revoked API key, or the key lacks mcp:read")
            return
        if not rate_limiter.allow(caller.key_id, get_settings().rate_limit_per_minute):
            await _deny(send, 429, "rate limit exceeded")
            return
        await self.app(scope, receive, send)


async def _deny(send: Send, status: int, message: str) -> None:
    body = json.dumps({"detail": message}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")]})
    await send({"type": "http.response.body", "body": body})


def build_mcp_app():
    settings = get_settings()
    hosts = [h.strip() for h in settings.mcp_allowed_hosts.split(",") if h.strip()]
    security = (TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts)
                if hosts else TransportSecuritySettings(enable_dns_rebinding_protection=False))
    starlette_app = mcp.streamable_http_app(streamable_http_path="/mcp", stateless_http=True, json_response=True,
                                            transport_security=security)
    return BearerGuard(starlette_app)
