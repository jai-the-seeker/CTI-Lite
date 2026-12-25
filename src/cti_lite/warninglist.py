"""Known-good values that must never be served as block grade."""

from __future__ import annotations

import ipaddress

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AllowlistEntry

PUBLIC_RESOLVERS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
}

# Ranges that never carry real attacker traffic. Documentation ranges (TEST-NET) are left out on purpose:
# feeds do not contain them, and tests use them as sample data.
NON_ROUTABLE = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]

# Small built-in list of very common domains (and their subdomains). Extend it from the UI or API.
COMMON_DOMAINS = {
    "google.com", "googleapis.com", "gstatic.com", "youtube.com", "microsoft.com", "windows.com",
    "windowsupdate.com", "office.com", "office365.com", "live.com", "outlook.com", "azure.com",
    "apple.com", "icloud.com", "amazon.com", "amazonaws.com", "cloudflare.com", "akamai.net",
    "akamaiedge.net", "facebook.com", "instagram.com", "whatsapp.com", "twitter.com", "x.com",
    "linkedin.com", "wikipedia.org", "mozilla.org", "yahoo.com", "bing.com", "github.com",
}


class Warninglist:
    """In-memory view of the built-in list plus active allowlist rows."""

    def __init__(self, entries: list[AllowlistEntry] | None = None):
        self.exact: dict[str, set[str]] = {}
        self.suffix_domains: set[str] = set(COMMON_DOMAINS)
        self.networks: list[ipaddress._BaseNetwork] = []
        for e in entries or []:
            if e.type == "cidr":
                try:
                    self.networks.append(ipaddress.ip_network(e.value, strict=False))
                except ValueError:
                    continue
            elif e.type == "domain" and e.include_subdomains:
                self.suffix_domains.add(e.value)
            else:
                self.exact.setdefault(e.type, set()).add(e.value)

    @classmethod
    def load(cls, session: Session) -> "Warninglist":
        rows = session.scalars(select(AllowlistEntry).where(AllowlistEntry.status == "active")).all()
        return cls(list(rows))

    def match(self, obs_type: str, value: str) -> str | None:
        """Return a reason string if the value is known-good, else None."""
        if value in self.exact.get(obs_type, set()):
            return "allowlist"
        if obs_type in ("ipv4", "ipv6"):
            ip = ipaddress.ip_address(value)
            if ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified or \
                    any(ip.version == n.version and ip in n for n in NON_ROUTABLE):
                return "private or reserved address"
            if value in PUBLIC_RESOLVERS:
                return "public DNS resolver"
            for net in self.networks:
                if ip.version == net.version and ip in net:
                    return "allowlisted network"
        if obs_type == "domain":
            if self._domain_listed(value):
                return "common domain"
        return None

    def _domain_listed(self, domain: str) -> bool:
        parts = domain.split(".")
        for i in range(len(parts) - 1):
            if ".".join(parts[i:]) in self.suffix_domains:
                return True
        return False
