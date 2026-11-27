"""IOC normalisation for blocking connectors (firewalls, proxies).

``parse(raw, ...)`` turns what a workflow passes (strings, or alert observables such as
``{"type": "ip", "value": "1.2.3.4"}``) into blockable indicators and a list of skipped
ones with the reason. Only addresses and domains can become firewall objects; URLs, hashes,
e-mail addresses and the like are skipped, never guessed into something broader.

Guards against blocking yourself: private, shared carrier (CGNAT), loopback, link-local,
documentation, multicast and reserved addresses, and any network overlapping them, are refused
unless the connection sets ``allow_private: true``; networks broader than ``min_prefix_v4`` /
``min_prefix_v6`` are refused; ``never_block`` lists addresses, networks and domains (a domain
also covers its subdomains, and its parents are refused) that are never blocked. An IPv4
address written as IPv6 (::ffff:a.b.c.d) is blocked as IPv4, and the IPv4 address inside a
NAT64, 6to4 or Teredo address must pass the same guards.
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


# Ranges that are never a remote attacker's own address (IANA special-purpose registries):
# private, shared carrier space (CGNAT, RFC 6598), loopback, link-local, documentation,
# benchmarking, multicast, reserved and the IPv6 transition ranges. Compared by overlap, so a
# network that only covers part of one is refused as well.
_SPECIAL = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::/96", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
    "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)]
# IPv6 ranges that carry an IPv4 address inside: NAT64 (well-known prefix), 6to4, Teredo.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_EMBEDS_V4 = [_NAT64, ipaddress.ip_network("2002::/16"), ipaddress.ip_network("2001::/32")]

Net = Any  # ipaddress.IPv4Network | ipaddress.IPv6Network


def _unmap(net: Net) -> Net:
    """An IPv4 address written as IPv6 (::ffff:a.b.c.d, the way dual-stack servers log
    IPv4 clients) is that IPv4 address."""
    if net.version == 6 and net.prefixlen == 128 and net.network_address.ipv4_mapped:
        return ipaddress.ip_network(net.network_address.ipv4_mapped)
    return net


def _embedded_v4(net: Net) -> Optional[List[Net]]:
    """The IPv4 addresses an IPv6 address carries inside it ([] for none). None for an IPv6
    network that overlaps a range embedding IPv4: what it covers in IPv4 terms is not
    checked, so it is refused."""
    if net.version == 4 or not any(net.overlaps(e) for e in _EMBEDS_V4):
        return []
    if net.prefixlen != net.max_prefixlen:
        return None
    a = net.network_address
    found = []
    if a in _NAT64:
        found.append(ipaddress.IPv4Address(int(a) & 0xFFFFFFFF))
    if a.sixtofour:
        found.append(a.sixtofour)
    if a.teredo:
        found.extend(a.teredo)
    return [ipaddress.ip_network(x) for x in found]


def _special(net: Net) -> bool:
    return any(net.version == s.version and net.overlaps(s) for s in _SPECIAL) or not net.network_address.is_global


def _policy(cfg: Dict[str, Any]):
    nets, domains = [], []
    for v in cfg.get("never_block") or []:
        v = str(v).strip().lower().rstrip(".")
        if not v:
            continue
        try:
            nets.append(_unmap(ipaddress.ip_network(v, strict=False)))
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
            net = _unmap(net)
            minimum = min4 if net.version == 4 else min6
            if net.prefixlen < minimum:
                skip(value, f"network broader than /{minimum} (min_prefix_v{net.version})")
                continue
            embedded = _embedded_v4(net)
            if embedded is None:
                skip(value, "IPv6 network inside a range that embeds IPv4 addresses (NAT64, 6to4, Teredo)")
                continue
            if not allow_private and any(_special(n) for n in [net] + embedded):
                skip(value, "private, shared (CGNAT), loopback, link-local, multicast, documentation or reserved "
                            "address (allow_private is off)")
                continue
            if any(c.version == n.version and c.overlaps(n) for c in [net] + embedded for n in never_nets):
                skip(value, "overlaps never_block")
                continue
            addr = net.network_address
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
            # a parent of a protected name covers it on firewalls that match subdomains
            # (Check Point with domain_subdomains) and often shares its addresses
            covered = [n for n in never_domains if n.endswith("." + d)]
            if covered:
                skip(value, f"would also cover never_block {covered[0]}")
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
