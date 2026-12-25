"""TAXII 2.1 client for feeds that ISACs or vendors publish over TAXII."""

from __future__ import annotations

from ..records import PullResult
from .base import Connector, ConnectorError, register

TAXII_ACCEPT = "application/taxii+json;version=2.1"


@register
class Taxii21(Connector):
    kind = "taxii21"
    description = ("TAXII 2.1 collection. config: collection_url (ends with /collections/<id>/), "
                   "user + password_env for basic auth or token_env for a bearer token, page_size, max_pages")

    def _auth(self) -> tuple[dict, tuple[str, str] | None]:
        headers = {"Accept": TAXII_ACCEPT}
        token = self.secret("token_env")
        if token:
            headers["Authorization"] = f"Bearer {token}"
            return headers, None
        user = self.config.get("user")
        if user:
            return headers, (user, self.secret("password_env"))
        return headers, None

    def pull(self, cursor: dict) -> PullResult:
        coll = self.config.get("collection_url")
        if not coll:
            raise ConnectorError("taxii21 needs config.collection_url")
        url = coll.rstrip("/") + "/objects/"
        headers, auth = self._auth()
        params: dict = {"limit": int(self.config.get("page_size", 1000))}
        if cursor.get("added_after"):
            params["added_after"] = cursor["added_after"]
        objects: list[dict] = []
        newest = cursor.get("added_after")
        for _ in range(int(self.config.get("max_pages", 50))):
            try:
                resp = self.client.get(url, params=params, headers=headers, auth=auth)
            except Exception as exc:
                raise ConnectorError(f"TAXII request failed: {exc}") from exc
            if resp.status_code >= 400:
                raise ConnectorError(f"TAXII server returned HTTP {resp.status_code}")
            if len(resp.content) > self.settings.feed_max_bytes:
                raise ConnectorError("TAXII page larger than the size limit")
            env = resp.json() if resp.content else {}
            objects.extend(env.get("objects") or [])
            last = resp.headers.get("X-TAXII-Date-Added-Last")
            if last and (newest is None or last > newest):
                newest = last
            if not env.get("more") or not env.get("next"):
                break
            params = {"limit": params["limit"], "next": env["next"]}
            if cursor.get("added_after"):
                params["added_after"] = cursor["added_after"]
        return PullResult(stix_objects=objects, cursor={"added_after": newest} if newest else cursor)
