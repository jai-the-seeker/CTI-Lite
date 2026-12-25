from __future__ import annotations

import os
from typing import ClassVar

import httpx

from ..config import Settings
from ..models import Source
from ..records import PullResult


class ConnectorError(Exception):
    pass


registry: dict[str, type["Connector"]] = {}


def register(cls: type["Connector"]) -> type["Connector"]:
    registry[cls.kind] = cls
    return cls


def get_connector(source: Source, settings: Settings, client: httpx.Client) -> "Connector":
    cls = registry.get(source.kind)
    if cls is None:
        raise ConnectorError(f"unknown connector kind {source.kind!r}")
    return cls(source, settings, client)


class Connector:
    kind: ClassVar[str] = ""
    #: settings needed in source.config, documented in docs/connectors.md
    description: ClassVar[str] = ""

    def __init__(self, source: Source, settings: Settings, client: httpx.Client):
        self.source = source
        self.settings = settings
        self.client = client
        self.config: dict = source.config or {}

    def pull(self, cursor: dict) -> PullResult:  # pragma: no cover - interface
        raise NotImplementedError

    # helpers -------------------------------------------------------------
    def secret(self, config_key: str, settings_attr: str | None = None) -> str:
        """Read a secret: source.config names an env var (e.g. {"auth_key_env": "CTI_ABUSECH_AUTH_KEY"})."""
        env_name = self.config.get(config_key)
        if env_name:
            val = os.environ.get(env_name, "")
            if val:
                return val
        if settings_attr:
            return getattr(self.settings, settings_attr, "") or ""
        return ""

    def fetch(self, method: str, url: str, **kwargs) -> bytes:
        """HTTP request with a size limit; raises ConnectorError on failure."""
        limit = self.settings.feed_max_bytes
        try:
            with self.client.stream(method, url, **kwargs) as resp:
                if resp.status_code >= 400:
                    raise ConnectorError(f"{method} {url} returned HTTP {resp.status_code}")
                chunks, size = [], 0
                for chunk in resp.iter_bytes():
                    size += len(chunk)
                    if size > limit:
                        raise ConnectorError(f"{url} is larger than the {limit} byte limit")
                    chunks.append(chunk)
                return b"".join(chunks)
        except httpx.HTTPError as exc:
            raise ConnectorError(f"{method} {url} failed: {exc}") from exc

    def fetch_json(self, method: str, url: str, **kwargs):
        import json

        body = self.fetch(method, url, **kwargs)
        try:
            return json.loads(body)
        except ValueError as exc:
            raise ConnectorError(f"{url} did not return JSON") from exc


def build_client(settings: Settings) -> httpx.Client:
    return httpx.Client(timeout=settings.http_timeout, follow_redirects=True,
                        headers={"User-Agent": settings.user_agent})
