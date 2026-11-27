"""IOC normalisation for blocking connectors (firewalls, proxies).

``parse(raw, ...)`` turns what a workflow passes (strings, or alert observables such as
``{"type": "ip", "value": "1.2.3.4"}``) into blockable indicators and a list of skipped
ones with the reason. Only addresses and domains can become firewall objects; URLs, hashes,
e-mail addresses and the like are skipped, never guessed into something broader.

Guards against blocking yourself: private, loopback, link-local, multicast and reserved
addresses are refused unless the connection sets ``allow_private: true``; networks broader
than ``min_prefix_v4`` / ``min_prefix_v6`` are refused; ``never_block`` lists addresses,
networks and domains (a domain also covers its subdomains) that are never blocked.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
IP_TYPES = {"ip", "ipv4", "ipv6", "ip-any", "ip-src", "ip-dst", "cidr", "subnet", "network"}
DOMAIN_TYPES = {"domain", "fqdn", "hostname-public"}


class Indicator(dict):
    """One blockable IOC: kind (host | network | fqdn), family (4, 6 or None for fqdn),
    value (canonical: 1.2.3.4, 5.6.7.0/24, evil.example) and prefix for networks."""

    @property
    def kind(self) -> str:
        return self["kind"]

    @property
    def value(self) -> str:
        return self["value"]


def _entry(item: Any) -> Tuple[str, str]:
    if isinstance(item, dict):
        return str(item.get("value", "")).strip(), str(item.get("type", "")).strip().lower()
    return str(item or "").strip(), ""


def _policy(cfg: Dict[str, Any]):
    nets, domains = [], []
    for v in cfg.get("never_block") or []:
        v = str(v).strip().lower().rstrip(".")
        if not v:
            continue
        try:
            nets.append(ipaddress.ip_network(v, strict=False))
        except ValueError:
            domains.append(v.removeprefix("*.").lstrip("."))
    return nets, domains


def parse(raw: Iterable[Any], cfg: Optional[Dict[str, Any]] = None) -> Tuple[List[Indicator], List[Dict[str, str]]]:
    """Normalise raw IOCs with the connection's guard settings. Returns (indicators, skipped)."""
    cfg = cfg or {}
    allow_private = cfg.get("allow_private") is True
    min4 = int(cfg.get("min_prefix_v4", 24))
    min6 = int(cfg.get("min_prefix_v6", 48))
    never_nets, never_domains = _policy(cfg)
    out: List[Indicator] = []
    skipped: List[Dict[str, str]] = []
    seen = set()

    def skip(value: str, reason: str) -> None:
        skipped.append({"value": value, "reason": reason})

    for item in raw or []:
        value, typ = _entry(item)
        if not value:
            continue
        if typ and typ not in IP_TYPES and typ not in DOMAIN_TYPES:
            skip(value, f"type {typ!r} cannot be blocked by a firewall address (only ip and domain)")
            continue
        ind: Optional[Indicator] = None
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if typ in DOMAIN_TYPES:
                skip(value, "typed as a domain but is an address")
                continue
            minimum = min4 if net.version == 4 else min6
            if net.prefixlen < minimum:
                skip(value, f"network broader than /{minimum} (min_prefix_v{net.version})")
                continue
            addr = net.network_address
            if not allow_private and (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                                      or addr.is_reserved or addr.is_unspecified):
                skip(value, "private, loopback, link-local, multicast or reserved address (allow_private is off)")
                continue
            if any(net.version == n.version and net.subnet_of(n) for n in never_nets) or \
                    any(net.version == n.version and n.subnet_of(net) for n in never_nets):
                skip(value, "overlaps never_block")
                continue
            single = net.prefixlen == net.max_prefixlen
            ind = Indicator(kind="host" if single else "network", family=net.version,
                            value=str(addr) if single else str(net), prefix=net.prefixlen)
        else:
            if typ in IP_TYPES:
                skip(value, "not a valid IP address or network")
                continue
            d = value.lower().rstrip(".").removeprefix("*.")
            if "://" in d or "/" in d or "@" in d:
                skip(value, "not a domain (URLs and e-mail addresses are not blocked by address)")
                continue
            if not DOMAIN_RE.match(d):
                skip(value, "not a valid domain name")
                continue
            if any(d == n or d.endswith("." + n) for n in never_domains):
                skip(value, "listed in never_block")
                continue
            ind = Indicator(kind="fqdn", family=None, value=d, prefix=None)
        key = (ind.kind, ind.value)
        if key in seen:
            continue
        seen.add(key)
        out.append(ind)
    return out, skipped


def object_name(prefix: str, value: str, max_len: int, allowed: str = r"A-Za-z0-9._-") -> str:
    """A firewall object name for an IOC: prefix + value with characters outside ``allowed``
    replaced by "_", shortened with a hash suffix when longer than ``max_len``."""
    safe = re.sub(f"[^{allowed}]", "_", value)
    name = prefix + safe
    if len(name) <= max_len:
        return name
    digest = hashlib.sha256(value.encode()).hexdigest()[:10]
    return name[: max_len - 11] + "-" + digest
