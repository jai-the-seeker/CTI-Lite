"""MITRE ATT&CK STIX bundles (techniques, groups, software, mitigations)."""

from __future__ import annotations

import hashlib

from ..records import PullResult
from .base import Connector, ConnectorError, register

KEEP_TYPES = {"attack-pattern", "intrusion-set", "malware", "tool", "course-of-action", "campaign",
              "relationship", "x-mitre-tactic", "identity", "marking-definition"}


@register
class MitreAttack(Connector):
    kind = "mitre_attack"
    description = "MITRE ATT&CK bundle. config: url (enterprise by default)"

    def pull(self, cursor: dict) -> PullResult:
        url = self.config.get(
            "url", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json")
        body = self.fetch("GET", url)
        digest = hashlib.sha256(body).hexdigest()
        if digest == cursor.get("sha256"):
            return PullResult(cursor=cursor, notes=["bundle unchanged"])
        import json

        try:
            bundle = json.loads(body)
        except ValueError as exc:
            raise ConnectorError("ATT&CK bundle is not JSON") from exc
        objects = [o for o in bundle.get("objects", []) if o.get("type") in KEEP_TYPES
                   and not o.get("x_mitre_deprecated")]
        return PullResult(stix_objects=objects, cursor={"sha256": digest})
