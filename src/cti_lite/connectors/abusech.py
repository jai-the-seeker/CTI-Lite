"""abuse.ch feeds: ThreatFox, URLhaus, MalwareBazaar (need a free Auth-Key) and Feodo Tracker."""

from __future__ import annotations

from ..records import PullResult, Record
from ..stix import parse_ts
from .base import Connector, ConnectorError, register

THREATFOX_TYPES = {"ip:port": "ipv4", "domain": "domain", "url": "url", "md5_hash": "md5",
                   "sha1_hash": "sha1", "sha256_hash": "sha256"}


class _AbuseChKeyed(Connector):
    def auth_headers(self) -> dict:
        key = self.secret("auth_key_env", "abusech_auth_key")
        if not key:
            raise ConnectorError("abuse.ch Auth-Key is not set (CTI_ABUSECH_AUTH_KEY)")
        return {"Auth-Key": key}


@register
class ThreatFox(_AbuseChKeyed):
    kind = "threatfox"
    description = "abuse.ch ThreatFox recent IOCs. config: days (1-7), url, auth_key_env"

    def pull(self, cursor: dict) -> PullResult:
        url = self.config.get("url", "https://threatfox-api.abuse.ch/api/v1/")
        days = int(self.config.get("days", 1))
        data = self.fetch_json("POST", url, json={"query": "get_iocs", "days": max(1, min(7, days))},
                               headers=self.auth_headers())
        status = data.get("query_status")
        if status not in ("ok", "no_result"):
            raise ConnectorError(f"ThreatFox answered query_status={status!r}")
        records = []
        for item in data.get("data") or []:
            t = THREATFOX_TYPES.get(str(item.get("ioc_type", "")).lower())
            if not t or not item.get("ioc"):
                continue
            labels = [x for x in [item.get("threat_type")] if x] + [str(x) for x in (item.get("tags") or [])]
            records.append(Record(
                type=t, value=str(item["ioc"]), labels=labels,
                malware=[item["malware_printable"]] if item.get("malware_printable") and item.get("malware_printable") != "Unknown malware" else [],
                confidence=item.get("confidence_level"), first_seen=parse_ts(item.get("first_seen")),
                last_seen=parse_ts(item.get("last_seen")) or parse_ts(item.get("first_seen")),
                references=[item["reference"]] if item.get("reference") else [],
                extra={"threatfox_id": item.get("id")},
            ))
        return PullResult(records=records, cursor={"last_days": days})


@register
class URLhaus(_AbuseChKeyed):
    kind = "urlhaus"
    description = "abuse.ch URLhaus recently added URLs. config: url, auth_key_env"

    def pull(self, cursor: dict) -> PullResult:
        url = self.config.get("url", "https://urlhaus-api.abuse.ch/v1/urls/recent/")
        data = self.fetch_json("GET", url, headers=self.auth_headers())
        if data.get("query_status") not in ("ok", "no_results", None):
            raise ConnectorError(f"URLhaus answered query_status={data.get('query_status')!r}")
        records = []
        for item in data.get("urls") or []:
            if not item.get("url"):
                continue
            labels = ["malware-distribution"] + [str(x) for x in (item.get("tags") or [])]
            if item.get("threat"):
                labels.append(str(item["threat"]))
            seen = parse_ts(item.get("date_added"))
            records.append(Record(
                type="url", value=str(item["url"]), labels=labels, confidence=75 if item.get("url_status") == "online" else 55,
                first_seen=seen, last_seen=parse_ts(item.get("last_online")) or seen,
                references=[item["urlhaus_reference"]] if item.get("urlhaus_reference") else [],
            ))
        return PullResult(records=records)


@register
class MalwareBazaar(_AbuseChKeyed):
    kind = "malwarebazaar"
    description = "abuse.ch MalwareBazaar recent samples (hashes). config: url, auth_key_env"

    def pull(self, cursor: dict) -> PullResult:
        url = self.config.get("url", "https://mb-api.abuse.ch/api/v1/")
        data = self.fetch_json("POST", url, data={"query": "get_recent", "selector": "time"}, headers=self.auth_headers())
        if data.get("query_status") not in ("ok", "no_results"):
            raise ConnectorError(f"MalwareBazaar answered query_status={data.get('query_status')!r}")
        records = []
        for item in data.get("data") or []:
            seen = parse_ts(item.get("first_seen"))
            labels = ["malicious-file"] + [str(x) for x in (item.get("tags") or [])]
            malware = [item["signature"]] if item.get("signature") else []
            ref = f"https://bazaar.abuse.ch/sample/{item['sha256_hash']}/" if item.get("sha256_hash") else None
            for field, t in (("sha256_hash", "sha256"), ("sha1_hash", "sha1"), ("md5_hash", "md5")):
                if item.get(field):
                    records.append(Record(type=t, value=str(item[field]), labels=labels, malware=malware, confidence=80,
                                          first_seen=seen, last_seen=seen, references=[ref] if ref else []))
        return PullResult(records=records)


@register
class FeodoTracker(Connector):
    kind = "feodo"
    description = "abuse.ch Feodo Tracker botnet C2 IP blocklist (no key). config: url"

    def pull(self, cursor: dict) -> PullResult:
        url = self.config.get("url", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json")
        data = self.fetch_json("GET", url)
        if isinstance(data, dict):
            data = data.get("data") or data.get("ipblocklist") or []
        records = []
        for item in data or []:
            ip = item.get("ip_address") or item.get("ip")
            if not ip:
                continue
            records.append(Record(
                type="ipv4", value=str(ip), labels=["botnet_cc"] + ([f"port:{item['port']}"] if item.get("port") else []),
                malware=[item["malware"]] if item.get("malware") else [], confidence=85,
                first_seen=parse_ts(item.get("first_seen")),
                last_seen=parse_ts(item.get("last_online")) or parse_ts(item.get("first_seen")),
                references=["https://feodotracker.abuse.ch/browse/host/" + str(ip) + "/"],
            ))
        return PullResult(records=records)
