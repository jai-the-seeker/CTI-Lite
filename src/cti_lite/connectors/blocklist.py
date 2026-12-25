"""Plain blocklists: any text or CSV list of IPs, domains, URLs or hashes at a web address."""

from __future__ import annotations

import csv
import io

from ..records import PullResult, Record
from ..stix import detect_type
from .base import Connector, ConnectorError, register


@register
class PlainBlocklist(Connector):
    kind = "blocklist"
    description = ("Text or CSV list at a URL. config: url, type (auto, ipv4, domain, url, sha256, ...), "
                   "format (text or csv), column (CSV column name or index), labels, malware")

    def pull(self, cursor: dict) -> PullResult:
        url = self.config.get("url")
        if not url:
            raise ConnectorError("blocklist needs config.url")
        text = self.fetch("GET", url).decode("utf-8", errors="replace")
        forced = self.config.get("type", "auto")
        labels = list(self.config.get("labels", ["blocklist"]))
        malware = list(self.config.get("malware", []))
        values: list[str] = []
        if self.config.get("format", "text") == "csv":
            col = self.config.get("column", 0)
            lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
            reader = csv.reader(io.StringIO("\n".join(lines)))
            rows = list(reader)
            if isinstance(col, str) and not col.isdigit():
                header = [h.strip().strip('"') for h in rows[0]] if rows else []
                if col not in header:
                    raise ConnectorError(f"column {col!r} not in CSV header")
                idx = header.index(col)
                rows = rows[1:]
            else:
                idx = int(col)
            values = [r[idx].strip().strip('"') for r in rows if len(r) > idx]
        else:
            for ln in text.splitlines():
                ln = ln.split("#", 1)[0].split(";", 1)[0].strip()
                if ln:
                    values.append(ln.split()[0])
        records = []
        for v in values:
            t = detect_type(v) if forced == "auto" else forced
            if t:
                records.append(Record(type=t, value=v, labels=labels, malware=malware))
        return PullResult(records=records)
