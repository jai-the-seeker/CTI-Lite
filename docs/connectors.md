# Connectors

Each feed is a small plugin in `src/cti_lite/connectors/`. It only fetches and parses; normalizing, allowlisting, merging, scoring and storing are shared. Secrets are never stored in the database: a source's `config` names the environment variable that holds them.

| Kind | Feed | Key | Main config | Default schedule |
|---|---|---|---|---|
| `threatfox` | abuse.ch ThreatFox recent IOCs | `CTI_ABUSECH_AUTH_KEY` | `days` (1 to 7) | 30 min |
| `urlhaus` | abuse.ch URLhaus recent URLs | `CTI_ABUSECH_AUTH_KEY` | `url` | 30 min |
| `malwarebazaar` | abuse.ch MalwareBazaar recent sample hashes | `CTI_ABUSECH_AUTH_KEY` | `url` | 60 min |
| `feodo` | abuse.ch Feodo Tracker botnet C2 IPs | none | `url` | 60 min |
| `cisa_kev` | CISA Known Exploited Vulnerabilities | none | `url` | daily |
| `mitre_attack` | MITRE ATT&CK STIX bundle | none | `url` (enterprise by default) | weekly |
| `otx` | AlienVault OTX subscribed pulses | `CTI_OTX_API_KEY` | `max_pages` | 60 min |
| `misp_feed` | Any MISP feed (manifest.json + events) | optional, `auth_env` | `url`, `max_events` | 30 min suggested |
| `taxii21` | A TAXII 2.1 collection | `token_env` or `user` + `password_env` | `collection_url`, `page_size` | 60 min suggested |
| `blocklist` | Text or CSV list at a URL | none | `url`, `type`, `format`, `column`, `labels`, `malware` | 60 min suggested |

Uploads (STIX bundle, CSV with `type,value,labels,malware,confidence,tlp` columns, or one value per line) go through `POST /v1/admin/upload` and are recorded under the `analyst-upload` source.

## Reliability and confidence

Each source has an Admiralty reliability grade (A to F) set by us, and a default confidence used when the feed gives none. Both feed the score (see the design document, section 6).

## Feed terms

Feed terms differ and some free feeds limit commercial use. Each source has a `terms` field; check them before data from a feed is used in DeepTrustxAI deployments.

## Writing a connector

```python
from cti_lite.connectors.base import Connector, register
from cti_lite.records import PullResult, Record

@register
class MyFeed(Connector):
    kind = "my_feed"
    description = "What it pulls. config: url"

    def pull(self, cursor: dict) -> PullResult:
        data = self.fetch_json("GET", self.config["url"])
        records = [Record(type="domain", value=d) for d in data["domains"]]
        return PullResult(records=records, cursor={"etag": "..."})
```

Import the module in `connectors/__init__.py`, and add a test with a recorded response in `tests/fixtures/`.
