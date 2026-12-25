"""CISA Known Exploited Vulnerabilities catalog."""

from __future__ import annotations

from ..records import PullResult, Record
from ..stix import parse_ts
from .base import Connector, register


@register
class CisaKev(Connector):
    kind = "cisa_kev"
    description = "CISA KEV catalog (open JSON). config: url"

    def pull(self, cursor: dict) -> PullResult:
        url = self.config.get("url", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        data = self.fetch_json("GET", url)
        version = data.get("catalogVersion")
        if version and version == cursor.get("catalog_version"):
            return PullResult(cursor=cursor, notes=["catalog unchanged"])
        records = []
        for v in data.get("vulnerabilities") or []:
            cve = v.get("cveID")
            if not cve:
                continue
            added = parse_ts(v.get("dateAdded"))
            labels = ["known-exploited"]
            if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known":
                labels.append("ransomware")
            records.append(Record(
                type="cve", value=cve, labels=labels, confidence=100, first_seen=added, last_seen=added,
                description=v.get("shortDescription"), name=v.get("vulnerabilityName"),
                references=[f"https://nvd.nist.gov/vuln/detail/{cve}"],
                extra={k: v.get(k) for k in ("vendorProject", "product", "vulnerabilityName", "dateAdded",
                                             "dueDate", "requiredAction", "knownRansomwareCampaignUse") if v.get(k)},
            ))
        return PullResult(records=records, cursor={"catalog_version": version})
