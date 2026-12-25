"""MISP feeds (manifest.json plus one JSON file per event), pulled straight from the feed URL."""

from __future__ import annotations

from datetime import datetime, timezone

from ..records import PullResult, Record
from .base import Connector, ConnectorError, register

MISP_TYPES = {"ip-dst": "ipv4", "ip-src": "ipv4", "ip-dst|port": "ipv4", "ip-src|port": "ipv4",
              "domain": "domain", "hostname": "domain", "domain|ip": "domain", "url": "url", "uri": "url",
              "md5": "md5", "sha1": "sha1", "sha256": "sha256", "filename|md5": "md5", "filename|sha1": "sha1",
              "filename|sha256": "sha256", "email-src": "email", "email-dst": "email", "vulnerability": "cve"}
THREAT_LEVEL_CONFIDENCE = {"1": 85, "2": 70, "3": 55, "4": 40}


def _value(attr_type: str, value: str) -> str:
    if "|" in attr_type and "|" in value:
        left, right = value.split("|", 1)
        if attr_type.startswith("filename|"):
            return right
        if attr_type.endswith("|port"):
            return left
        if attr_type == "domain|ip":
            return left
    return value


@register
class MispFeed(Connector):
    kind = "misp_feed"
    description = "A MISP feed URL (directory with manifest.json). config: url, auth_env (optional env var holding an Authorization header value), max_events"

    def _headers(self) -> dict:
        token = self.secret("auth_env")
        return {"Authorization": token} if token else {}

    def pull(self, cursor: dict) -> PullResult:
        base = (self.config.get("url") or "").rstrip("/")
        if not base:
            raise ConnectorError("misp_feed needs config.url")
        manifest = self.fetch_json("GET", f"{base}/manifest.json", headers=self._headers())
        if not isinstance(manifest, dict):
            raise ConnectorError("manifest.json is not an object")
        since = int(cursor.get("timestamp", 0))
        events = sorted(((int(meta.get("timestamp", 0)), uuid) for uuid, meta in manifest.items()
                         if isinstance(meta, dict) and int(meta.get("timestamp", 0)) > since))
        events = events[: int(self.config.get("max_events", 200))]
        records: list[Record] = []
        newest = since
        for stamp, uuid in events:
            doc = self.fetch_json("GET", f"{base}/{uuid}.json", headers=self._headers())
            event = doc.get("Event", doc)
            records.extend(self._event_records(event, base, uuid))
            newest = max(newest, stamp)
        return PullResult(records=records, cursor={"timestamp": newest})

    def _event_records(self, event: dict, base: str, uuid: str) -> list[Record]:
        tags = [t.get("name") for t in event.get("Tag") or [] if isinstance(t, dict) and t.get("name")]
        tlp = next((t.split(":", 1)[1] for t in tags if t.lower().startswith("tlp:")), None)
        labels = [t for t in tags if not t.lower().startswith("tlp:") and not t.startswith("misp-galaxy:")][:10]
        malware = [t.split("=", 1)[1].strip('"') for t in tags
                   if t.startswith("misp-galaxy:malpedia=") or t.startswith("misp-galaxy:mitre-malware=")]
        attack = [t.split(" - ")[-1].strip('"') for t in tags if t.startswith("misp-galaxy:mitre-attack-pattern=")]
        confidence = THREAT_LEVEL_CONFIDENCE.get(str(event.get("threat_level_id", "")), 50)
        attrs = list(event.get("Attribute") or [])
        for obj in event.get("Object") or []:
            attrs.extend(obj.get("Attribute") or [])
        out = []
        for a in attrs:
            t = MISP_TYPES.get(a.get("type", ""))
            if not t or not a.get("value"):
                continue
            if a.get("to_ids") is False or str(a.get("to_ids")).lower() in ("0", "false"):
                continue
            seen = datetime.fromtimestamp(int(a.get("timestamp") or event.get("timestamp") or 0), tz=timezone.utc)
            value = _value(a["type"], str(a["value"]))
            if t == "ipv4" and ":" in value and value.count(":") > 1:
                t = "ipv6"
            out.append(Record(type=t, value=value, labels=labels, malware=malware, attack_ids=attack,
                              confidence=confidence, first_seen=seen, last_seen=seen,
                              description=event.get("info"), references=[f"{base}/{uuid}.json"],
                              tlp=tlp if tlp in ("white", "clear", "green", "amber", "red") else None))
        return out
