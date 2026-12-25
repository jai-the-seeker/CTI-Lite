"""AlienVault OTX: indicators from the pulses the key is subscribed to."""

from __future__ import annotations

from ..records import PullResult, Record
from ..stix import now_utc, parse_ts, ts
from .base import Connector, ConnectorError, register

OTX_TYPES = {"IPv4": "ipv4", "IPv6": "ipv6", "domain": "domain", "hostname": "domain", "URL": "url",
             "FileHash-MD5": "md5", "FileHash-SHA1": "sha1", "FileHash-SHA256": "sha256", "email": "email",
             "CVE": "cve"}


@register
class OTX(Connector):
    kind = "otx"
    description = "AlienVault OTX subscribed pulses. config: url, api_key_env, max_pages"

    def pull(self, cursor: dict) -> PullResult:
        key = self.secret("api_key_env", "otx_api_key")
        if not key:
            raise ConnectorError("OTX API key is not set (CTI_OTX_API_KEY)")
        base = self.config.get("url", "https://otx.alienvault.com/api/v1/pulses/subscribed")
        since = cursor.get("modified_since")
        params = {"limit": 50, "page": 1}
        if since:
            params["modified_since"] = since
        started = now_utc()
        records: list[Record] = []
        newest = since
        url: str | None = base
        pages = 0
        while url and pages < int(self.config.get("max_pages", 20)):
            data = self.fetch_json("GET", url, headers={"X-OTX-API-KEY": key}, params=params if pages == 0 else None)
            pages += 1
            for pulse in data.get("results") or []:
                malware = [m.get("display_name") or m.get("id") for m in pulse.get("malware_families") or [] if isinstance(m, dict)]
                malware += [m for m in pulse.get("malware_families") or [] if isinstance(m, str)]
                attack = [a.get("id") if isinstance(a, dict) else a for a in pulse.get("attack_ids") or []]
                ref = f"https://otx.alienvault.com/pulse/{pulse.get('id')}" if pulse.get("id") else None
                tlp = (pulse.get("tlp") or "").lower() or None
                for ind in pulse.get("indicators") or []:
                    t = OTX_TYPES.get(ind.get("type", ""))
                    if not t or not ind.get("indicator"):
                        continue
                    if ind.get("is_active") == 0:
                        continue
                    records.append(Record(
                        type=t, value=str(ind["indicator"]), labels=[str(x) for x in pulse.get("tags") or []][:10],
                        malware=[m for m in malware if m], attack_ids=[a for a in attack if a],
                        first_seen=parse_ts(ind.get("created")), last_seen=parse_ts(pulse.get("modified")),
                        description=pulse.get("name"), references=[ref] if ref else [],
                        tlp=tlp if tlp in ("white", "clear", "green", "amber", "red") else None,
                    ))
                if pulse.get("modified") and (newest is None or pulse["modified"] > newest):
                    newest = pulse["modified"]
            url = data.get("next")
        return PullResult(records=records, cursor={"modified_since": newest or ts(started)})
