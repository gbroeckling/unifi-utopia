"""Which devices the controller keeps off the internet, read from its own firewall.

Two kinds of controller:
  - Legacy firewall (rest/firewallrule): WAN_OUT rules run in rule_index order
    and the first match wins, so an accept for one address above a drop for a
    whole range is an exception to it.
  - Zone-based firewall (v2 firewall-policies): policies into the External
    zone, in index order.

Only a drop of all internet traffic counts as cutting a device off: a drop
limited to a port, protocol or destination doesn't. An accept above it counts
as an exception whatever it is limited to, so a device is never called
contained when part of its traffic may still get out.

All pure functions over API rows, so they're easy to test.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from typing import Any

# Rules UniFi Utopia creates go from here up (rule_index 2000 is refused on
# Network 10 with FirewallRuleIndexOutOfRange; 20000+ works).
FIRST_RULE_INDEX = 20000
OUR_RULE_PREFIX = "UniFi Utopia: "


@dataclass
class Rule:
    """One firewall rule or policy, reduced to what decides internet access."""

    id: str
    name: str
    index: int
    action: str                 # "accept" or "drop"
    source: str                 # "firewall_rule" or "firewall_policy"
    any_source: bool = False
    nets: list[ipaddress.IPv4Network] = field(default_factory=list)
    ranges: list[tuple[int, int]] = field(default_factory=list)
    macs: set[str] = field(default_factory=set)
    network_ids: set[str] = field(default_factory=set)
    whole: bool = True          # all internet traffic, not just some ports/protocols/destinations
    new_connections: bool = True  # matches new connections (not only established/related)
    zone_networks: set[str] | None = None  # zone-based: only clients on these networks

    def matches(self, ip: str, mac: str = "", network_id: str = "") -> bool:
        if self.zone_networks is not None:
            if network_id:
                if network_id not in self.zone_networks:
                    return False
            elif self.action != "accept":
                return False     # can't tell which zone it's in: a block doesn't count, an accept might
        if self.any_source:
            return True
        if mac and mac.lower() in self.macs:
            return True
        if network_id and network_id in self.network_ids:
            return True
        addr = _ip(ip)
        if addr is None:
            return False
        n = int(addr)
        return any(addr in net for net in self.nets) or any(a <= n <= b for a, b in self.ranges)

    def is_range(self) -> bool:
        """Covers more than one address (everyone, a subnet, a range or a whole network)."""
        return bool(self.any_source or self.network_ids or self.ranges
                    or any(net.num_addresses > 1 for net in self.nets))

    def addresses(self) -> str:
        """The source as the controller shows it: '192.168.2.0/24', '192.168.2.245'..."""
        parts = [str(n) if n.num_addresses > 1 else str(n.network_address) for n in self.nets]
        parts += [f"{ipaddress.IPv4Address(a)}-{ipaddress.IPv4Address(b)}" for a, b in self.ranges]
        parts += sorted(self.macs)
        if self.network_ids:
            parts.append("a whole network")
        return ", ".join(parts) or ("any" if self.any_source else "")

    def overlaps(self, other: Rule) -> bool:
        """True if any address this rule's source names falls inside *other*'s."""
        if other.any_source or self.any_source:
            return True
        if self.macs & other.macs or self.network_ids & other.network_ids:
            return True
        for net in self.nets:
            for o in other.nets:
                if net.overlaps(o):
                    return True
            if any(a <= int(net.network_address) <= b or a <= int(net.broadcast_address) <= b
                   for a, b in other.ranges):
                return True
        for a, b in self.ranges:
            if any(a <= int(o.network_address) <= b or int(o.network_address) <= a <= int(o.broadcast_address)
                   for o in other.nets):
                return True
            if any(a <= ob and oa <= b for oa, ob in other.ranges):
                return True
        return False


def _ip(value: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(str(value).strip())
    except ValueError:
        return None


def _add_address(rule: Rule, value: str) -> bool:
    """Add '192.168.2.0/24', '192.168.2.5' or '192.168.2.10-192.168.2.20' to a
    rule's source. False if it isn't an IPv4 address we can read."""
    value = str(value or "").strip()
    if not value:
        return True
    if "-" in value:
        a, _, b = value.partition("-")
        lo, hi = _ip(a), _ip(b)
        if lo is None or hi is None:
            return False
        rule.ranges.append((int(lo), int(hi)))
        return True
    try:
        rule.nets.append(ipaddress.IPv4Network(value, strict=False))
        return True
    except ValueError:
        return False


# ── legacy firewall (rest/firewallrule) ─────────────────────────────────


def parse_firewall_rules(rules: list[dict[str, Any]], groups: list[dict[str, Any]] | None = None) -> list[Rule]:
    """Enabled WAN_OUT rules, in the order the controller runs them."""
    kinds = {g.get("_id"): g.get("group_type") for g in groups or []}
    members = {g.get("_id"): g.get("group_members") or [] for g in groups or []}
    out = []
    for r in rules or []:
        if not r.get("enabled", True) or r.get("ruleset") != "WAN_OUT":
            continue
        action = "accept" if r.get("action") == "accept" else "drop" if r.get("action") in ("drop", "reject") else None
        if action is None:
            continue
        try:
            index = int(r.get("rule_index") or 0)
        except (TypeError, ValueError):
            index = 0
        rule = Rule(id=str(r.get("_id", "")), name=str(r.get("name", "")), index=index,
                    action=action, source="firewall_rule")
        readable = _add_address(rule, r.get("src_address", ""))
        limited = False
        for gid in r.get("src_firewallgroup_ids") or []:
            if kinds.get(gid) == "address-group":
                for m in members.get(gid, []):
                    readable = _add_address(rule, m) and readable
            elif kinds.get(gid) == "port-group":
                limited = True       # source ports: only some of its traffic
            else:
                readable = False     # IPv6 group, or groups we couldn't read
        if r.get("src_mac_address"):
            rule.macs.add(str(r["src_mac_address"]).lower())
        if r.get("src_networkconf_id"):
            if r.get("src_networkconf_type", "NETv4") == "NETv4":
                rule.network_ids.add(str(r["src_networkconf_id"]))
            else:
                readable = False     # ADDRv4: the network's own gateway address only
        if not readable:
            # An address or group we can't read (IPv6, a group we don't have...):
            # a drop never counts as cutting anyone off; an accept might be an
            # exception for anyone, so it counts as one for everyone.
            rule.whole = False
            if action == "accept":
                rule.any_source = True
        elif not (rule.nets or rule.ranges or rule.macs or rule.network_ids):
            rule.any_source = True
        port = r.get("dst_port") or ""
        rule.whole = rule.whole and not limited and (
            (r.get("protocol") or "all") == "all" and not r.get("protocol_match_excepted")
            and not r.get("dst_address") and not r.get("dst_firewallgroup_ids")
            and not r.get("dst_networkconf_id") and not port and not r.get("ipsec")
        )
        states = [r.get(k) for k in ("state_new", "state_established", "state_related", "state_invalid")]
        rule.new_connections = bool(r.get("state_new")) or not any(states)
        out.append(rule)
    out.sort(key=lambda x: x.index)
    return out


# ── zone-based firewall (v2 firewall-policies) ──────────────────────────


def parse_firewall_policies(policies: list[dict[str, Any]], zones: list[dict[str, Any]] | None = None) -> list[Rule]:
    """Enabled policies into the External zone, in index order. The built-in
    ones are left out: the user's own policies come before them."""
    external = {z.get("_id") for z in zones or [] if z.get("zone_key") == "external"}
    if not external:
        return []
    zone_nets = {z.get("_id"): {str(n) for n in z.get("network_ids") or []} for z in zones or []}
    out = []
    for p in policies or []:
        if not p.get("enabled", True) or p.get("predefined"):
            continue
        if str(p.get("ip_version", "BOTH")).upper() == "IPV6":
            continue
        dst = p.get("destination") or {}
        if dst.get("zone_id") not in external:
            continue
        act = str(p.get("action", "")).upper()
        action = "accept" if act == "ALLOW" else "drop" if act in ("BLOCK", "REJECT") else None
        if action is None:
            continue
        src = p.get("source") or {}
        rule = Rule(id=str(p.get("_id", "")), name=str(p.get("name", "")), index=int(p.get("index") or 0),
                    action=action, source="firewall_policy", zone_networks=zone_nets.get(src.get("zone_id")))
        target = str(src.get("matching_target", "ANY")).upper()
        readable = not src.get("match_opposite_ips") and not src.get("match_opposite_networks")
        if target == "ANY":
            rule.any_source = True
        elif target == "IP":
            for ip in src.get("ips") or []:
                readable = _add_address(rule, ip) and readable
        elif target == "CLIENT":
            rule.macs |= {str(m).lower() for m in src.get("client_macs") or []}
        elif target == "NETWORK":
            rule.network_ids |= {str(n) for n in src.get("network_ids") or []}
        else:
            readable = False
        if not readable:
            rule.any_source = action == "accept"     # see parse_firewall_rules
            rule.whole = False
        schedule = (p.get("schedule") or {}).get("mode", "ALWAYS")
        rule.whole = rule.whole and (
            str(p.get("protocol") or "all").lower() == "all"
            and str(dst.get("matching_target", "ANY")).upper() == "ANY"
            and str(dst.get("port_matching_type", "ANY")).upper() == "ANY"
            and str(src.get("port_matching_type", "ANY")).upper() == "ANY"
            and schedule == "ALWAYS"
        )
        state_type = str(p.get("connection_state_type") or "ALL").upper()
        rule.new_connections = state_type == "ALL" or "NEW" in [str(s).upper() for s in p.get("connection_states") or []]
        out.append(rule)
    out.sort(key=lambda x: x.index)
    return out


# ── what the rules mean for a device ─────────────────────────────────────


def blocking_rule(rules: list[Rule], ip: str, mac: str = "", network_id: str = "") -> Rule | None:
    """The rule that cuts this device off from the internet, or None.

    Rules run in order and the first one that matches decides. An accept that
    matches first (even one limited to some ports) means the device isn't cut
    off; a drop limited to some traffic is passed over, as the controller
    would for everything else."""
    for rule in rules:
        if not rule.new_connections or not rule.matches(ip, mac, network_id):
            continue
        if rule.action == "accept":
            return None
        if rule.whole:
            return rule
    return None


def range_rules(rules: list[Rule]) -> list[dict[str, Any]]:
    """Drops that cut a whole range off the internet, each with the accepts
    above it that make exceptions inside that range (a NAS, say)."""
    out = []
    for i, rule in enumerate(rules):
        if rule.action != "drop" or not rule.whole or not rule.new_connections or not rule.is_range():
            continue
        exceptions = [{"name": r.name, "address": r.addresses(), "rule_index": r.index, "id": r.id}
                      for r in rules[:i] if r.action == "accept" and r.new_connections and r.overlaps(rule)]
        out.append({
            "id": rule.id, "name": rule.name, "rule_index": rule.index, "source": rule.source,
            "cidr": rule.addresses(), "exceptions": exceptions, "_rule": rule,
        })
    return out


def rule_for_range(rules: list[Rule], cidr: str) -> dict[str, Any] | None:
    """The range rule that covers all of *cidr* (the local-only subnet), if
    any. It doesn't have to be exact: a drop for 192.168.2.0/23 covers .2.x
    too, but one for 192.168.2.128/25 doesn't."""
    try:
        local = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError:
        return None
    lo, hi = int(local.network_address), int(local.broadcast_address)
    for r in range_rules(rules):
        rule = r["_rule"]
        if (rule.any_source and rule.source == "firewall_rule") or any(local.subnet_of(n) for n in rule.nets) \
                or any(a <= lo and hi <= b for a, b in rule.ranges):
            return r
    return None


def local_only_names(rules: list[Rule], cidr: str) -> set[str]:
    """Lower-case names of the rules that keep devices local-only: the range
    rule for *cidr*. Blocks they log are containment working, not threats."""
    found = rule_for_range(rules, cidr)
    return {found["name"].lower()} if found and found["name"] else set()


# ── creating the range rule (legacy firewall) ────────────────────────────


def free_indexes(rules: list[dict[str, Any]], count: int, ruleset: str = "WAN_OUT") -> list[int]:
    """*count* unused rule_index values from FIRST_RULE_INDEX up, in order."""
    used = set()
    for r in rules or []:
        if r.get("ruleset") == ruleset:
            try:
                used.add(int(r.get("rule_index") or 0))
            except (TypeError, ValueError):
                pass
    out, n = [], FIRST_RULE_INDEX
    while len(out) < count:
        if n not in used:
            out.append(n)
        n += 1
    return out


def _legacy_rule(name: str, action: str, src: str, index: int) -> dict[str, Any]:
    """A WAN_OUT rule in the shape the controller itself saves."""
    return {
        "name": name, "enabled": True, "action": action, "ruleset": "WAN_OUT", "rule_index": index,
        "protocol": "all", "protocol_match_excepted": False, "logging": False,
        "state_new": False, "state_established": False, "state_related": False, "state_invalid": False,
        "ipsec": "", "src_firewallgroup_ids": [], "src_mac_address": "", "src_address": src,
        "src_networkconf_id": "", "src_networkconf_type": "NETv4",
        "dst_firewallgroup_ids": [], "dst_address": "", "dst_networkconf_id": "", "dst_networkconf_type": "NETv4",
        "setting_preference": "manual",
    }


def range_rule_payloads(existing: list[dict[str, Any]], cidr: str,
                        exceptions: list[dict[str, str]]) -> list[dict[str, Any]]:
    """The rules to create, in order: an accept for each exception ({ip,
    name}), then the drop for the whole range below them."""
    ipaddress.IPv4Network(cidr, strict=False)        # raises ValueError on a bad range
    exc = [e for e in exceptions if _ip(e.get("ip", ""))]
    idx = free_indexes(existing, len(exc) + 1)
    out = [_legacy_rule(f"{OUR_RULE_PREFIX}allow {e.get('name') or e['ip']} ({e['ip']}) internet",
                        "accept", e["ip"], i) for e, i in zip(exc, idx)]
    out.append(_legacy_rule(f"{OUR_RULE_PREFIX}block {cidr} from internet (local-only)", "drop", cidr, idx[-1]))
    return out
