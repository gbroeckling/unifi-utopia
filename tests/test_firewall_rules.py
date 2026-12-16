"""Reading the controller's firewall: who it keeps off the internet, and the range rule with its exceptions."""
from __future__ import annotations

from custom_components.unifi_utopia.firewall_rules import (
    FIRST_RULE_INDEX, blocking_rule, free_indexes, local_only_names, parse_firewall_policies,
    parse_firewall_rules, range_rule_payloads, range_rules, rule_for_range,
)


def legacy(index, action, src="", name="", **kw):
    r = {"_id": f"r{index}", "name": name or f"rule {index}", "enabled": True, "ruleset": "WAN_OUT",
         "rule_index": index, "action": action, "protocol": "all", "src_address": src, "src_mac_address": "",
         "src_firewallgroup_ids": [], "src_networkconf_id": "", "src_networkconf_type": "NETv4",
         "dst_address": "", "dst_firewallgroup_ids": [], "dst_networkconf_id": "", "logging": False,
         "state_new": False, "state_established": False, "state_related": False, "state_invalid": False}
    r.update(kw)
    return r


# A real network's two rules: the NAS may go out, the rest of .2.x may not.
RULES = [
    legacy(20001, "drop", "192.168.2.0/24", "Block 192.168.2.x from internet (local-only)"),
    legacy(20000, "accept", "192.168.2.245", "Allow UNAS-2 internet (192.168.2.245)"),
]


def test_first_match_wins_and_an_accept_above_is_an_exception():
    rules = parse_firewall_rules(RULES)
    assert [r.index for r in rules] == [20000, 20001]
    assert blocking_rule(rules, "192.168.2.80").name.startswith("Block 192.168.2.x")
    assert blocking_rule(rules, "192.168.2.245") is None          # the NAS
    assert blocking_rule(rules, "192.168.3.216") is None          # outside the range
    assert blocking_rule(rules, "") is None


def test_range_rule_lists_its_exceptions():
    found = range_rules(parse_firewall_rules(RULES))
    assert len(found) == 1
    r = found[0]
    assert (r["cidr"], r["rule_index"], r["source"]) == ("192.168.2.0/24", 20001, "firewall_rule")
    assert [(e["address"], e["rule_index"]) for e in r["exceptions"]] == [("192.168.2.245", 20000)]
    assert rule_for_range(parse_firewall_rules(RULES), "192.168.2.0/24")["id"] == "r20001"
    assert local_only_names(parse_firewall_rules(RULES), "192.168.2.0/24") == {"block 192.168.2.x from internet (local-only)"}


def test_an_accept_below_the_drop_is_no_exception():
    rules = parse_firewall_rules([legacy(20000, "drop", "192.168.2.0/24"), legacy(20001, "accept", "192.168.2.245")])
    assert blocking_rule(rules, "192.168.2.245") is not None
    assert range_rules(rules)[0]["exceptions"] == []


def test_disabled_other_rulesets_and_partial_drops_dont_cut_anyone_off():
    rules = parse_firewall_rules([
        legacy(20000, "drop", "192.168.2.0/24", enabled=False),
        legacy(20001, "drop", "192.168.2.0/24", ruleset="LAN_IN"),
        legacy(20002, "drop", "192.168.2.0/24", protocol="tcp"),
        legacy(20003, "drop", "192.168.2.0/24", dst_port="443"),
        legacy(20004, "drop", "192.168.2.0/24", dst_address="8.8.8.8"),
        legacy(20005, "drop", "192.168.2.0/24", state_established=True, state_related=True),
    ])
    assert blocking_rule(rules, "192.168.2.80") is None
    assert range_rules(rules) == []


def test_a_partial_accept_above_still_counts_as_an_exception():
    # Only port 443 may go out, but that's not "cut off".
    rules = parse_firewall_rules([legacy(20000, "accept", "192.168.2.80", dst_port="443"),
                                  legacy(20001, "drop", "192.168.2.0/24")])
    assert blocking_rule(rules, "192.168.2.80") is None
    assert blocking_rule(rules, "192.168.2.81") is not None
    # An accept for established/related only lets no new connection out.
    rules = parse_firewall_rules([legacy(20000, "accept", "", state_established=True, state_related=True),
                                  legacy(20001, "drop", "192.168.2.0/24")])
    assert blocking_rule(rules, "192.168.2.81") is not None


def test_mac_group_and_network_sources():
    groups = [{"_id": "g1", "group_type": "address-group", "group_members": ["192.168.2.10-192.168.2.20", "10.0.0.5"]}]
    rules = parse_firewall_rules([
        legacy(20000, "drop", src_mac_address="AA:BB:CC:00:00:01"),
        legacy(20001, "drop", src_firewallgroup_ids=["g1"]),
        legacy(20002, "drop", src_networkconf_id="net-iot"),
    ], groups)
    assert blocking_rule(rules, "192.168.1.50", "aa:bb:cc:00:00:01").index == 20000
    assert blocking_rule(rules, "192.168.2.15").index == 20001
    assert blocking_rule(rules, "10.0.0.5").index == 20001
    assert blocking_rule(rules, "192.168.2.21") is None
    assert blocking_rule(rules, "192.168.5.9", network_id="net-iot").index == 20002
    assert [r["rule_index"] for r in range_rules(rules)] == [20001, 20002]   # one MAC isn't a range


def test_an_address_we_cant_read_never_stands_for_everyone():
    rules = parse_firewall_rules([legacy(20000, "drop", "fd00::/64")])
    assert blocking_rule(rules, "192.168.2.80") is None


def test_a_wider_rule_covers_the_local_range():
    rules = parse_firewall_rules([legacy(20000, "drop", "192.168.2.0/23")])
    assert rule_for_range(rules, "192.168.2.0/24")["cidr"] == "192.168.2.0/23"
    assert rule_for_range(rules, "192.168.8.0/24") is None


ZONES = [{"_id": "z-int", "zone_key": "internal", "network_ids": ["lan"]},
         {"_id": "z-iot", "zone_key": "internal", "network_ids": ["iot"]},
         {"_id": "z-ext", "zone_key": "external"}]


def policy(index, action, ips=None, **kw):
    p = {"_id": f"p{index}", "name": f"policy {index}", "enabled": True, "index": index, "action": action,
         "protocol": "all", "connection_state_type": "ALL", "schedule": {"mode": "ALWAYS"},
         "source": {"zone_id": "z-int", "matching_target": "IP" if ips else "ANY", "ips": ips or [],
                    "port_matching_type": "ANY"},
         "destination": {"zone_id": "z-ext", "matching_target": "ANY", "port_matching_type": "ANY"}}
    p.update(kw)
    return p


def test_zone_based_policies():
    rules = parse_firewall_policies([
        policy(10001, "BLOCK", ["192.168.2.0/24"]),
        policy(10000, "ALLOW", ["192.168.2.245"]),
        policy(9000, "BLOCK", ["192.168.9.0/24"], destination={"zone_id": "z-int", "matching_target": "ANY"}),
        policy(30000, "ALLOW", predefined=True),
    ], ZONES)
    assert [r.index for r in rules] == [10000, 10001]
    assert blocking_rule(rules, "192.168.2.80", network_id="lan").index == 10001
    assert blocking_rule(rules, "192.168.2.245", network_id="lan") is None
    assert blocking_rule(rules, "192.168.9.5", network_id="lan") is None   # not towards the internet
    assert blocking_rule(rules, "192.168.2.80") is None                    # which zone it's in is unknown
    r = rule_for_range(rules, "192.168.2.0/24")
    assert r["source"] == "firewall_policy" and r["exceptions"][0]["address"] == "192.168.2.245"
    assert parse_firewall_policies([policy(1, "BLOCK", ["192.168.2.0/24"])], []) == []   # legacy controller


def test_zone_policy_limited_to_some_traffic_isnt_a_cut_off():
    rules = parse_firewall_policies([
        policy(10000, "BLOCK", ["192.168.2.0/24"], protocol="tcp"),
        policy(10001, "BLOCK", ["192.168.3.0/24"], schedule={"mode": "CUSTOM"}),
        policy(10002, "BLOCK", ["192.168.4.0/24"], source={"zone_id": "z-int", "matching_target": "IP",
                                                          "ips": ["192.168.4.0/24"], "match_opposite_ips": True}),
    ], ZONES)
    for ip in ("192.168.2.5", "192.168.3.5", "192.168.4.5", "192.168.6.5"):
        assert blocking_rule(rules, ip, network_id="lan") is None


def test_zone_policy_only_covers_its_own_source_zone_and_ipv4():
    rules = parse_firewall_policies([
        policy(10000, "BLOCK", source={"zone_id": "z-iot", "matching_target": "ANY"}),
        policy(10001, "BLOCK", ["192.168.5.0/24"], ip_version="IPV6"),
    ], ZONES)
    assert blocking_rule(rules, "192.168.1.5", network_id="lan") is None     # a block from the IoT zone
    assert blocking_rule(rules, "192.168.7.5", network_id="iot").index == 10000
    assert blocking_rule(rules, "192.168.5.5", network_id="lan") is None     # IPv6 only


def test_source_groups_we_cant_read_never_stand_for_everyone():
    groups = [{"_id": "ports", "group_type": "port-group", "group_members": ["443"]},
              {"_id": "v6", "group_type": "ipv6-address-group", "group_members": ["fd00::/64"]},
              {"_id": "addr", "group_type": "address-group", "group_members": ["192.168.2.0/24"]}]
    for gids in (["missing"], ["v6"], ["addr", "ports"]):
        rules = parse_firewall_rules([legacy(20000, "drop", src_firewallgroup_ids=gids)], groups)
        assert blocking_rule(rules, "192.168.2.80") is None, gids
        assert blocking_rule(rules, "192.168.1.80") is None, gids
    # Groups not read at all (the call failed): same.
    assert blocking_rule(parse_firewall_rules([legacy(20000, "drop", src_firewallgroup_ids=["addr"])]),
                         "192.168.2.80") is None


def test_a_drop_for_part_of_the_range_isnt_the_range_rule():
    rules = parse_firewall_rules([legacy(20000, "drop", "192.168.2.128/25")])
    assert rule_for_range(rules, "192.168.2.0/24") is None
    assert blocking_rule(rules, "192.168.2.200") is not None                 # those devices are still cut off


def test_new_rules_use_free_indexes_from_20000_with_exceptions_above_the_drop():
    assert free_indexes(RULES, 2) == [20002, 20003]
    assert free_indexes([legacy(20000, "drop", ruleset="LAN_OUT")], 1) == [FIRST_RULE_INDEX]
    out = range_rule_payloads([], "192.168.2.0/24", [{"ip": "192.168.2.245", "name": "UNAS-2"}, {"ip": "bad"}])
    assert [(r["action"], r["src_address"], r["rule_index"]) for r in out] == [
        ("accept", "192.168.2.245", 20000), ("drop", "192.168.2.0/24", 20001)]
    assert all(r["ruleset"] == "WAN_OUT" and r["protocol"] == "all" and r["enabled"] for r in out)
    # What we create reads back as a range rule with its exception.
    made = [dict(r, _id=f"n{i}") for i, r in enumerate(out)]
    found = rule_for_range(parse_firewall_rules(made), "192.168.2.0/24")
    assert found["exceptions"][0]["address"] == "192.168.2.245"
    assert blocking_rule(parse_firewall_rules(made), "192.168.2.245") is None


def test_an_accept_we_cant_read_counts_as_an_exception_for_everyone():
    rules = parse_firewall_rules([legacy(20000, "accept", src_firewallgroup_ids=["missing"]),
                                  legacy(20001, "drop", "192.168.2.0/24")])
    assert blocking_rule(rules, "192.168.2.80") is None


def test_a_drop_for_everyone_covers_the_range():
    rules = parse_firewall_rules([legacy(20000, "drop", "")])
    assert rule_for_range(rules, "192.168.2.0/24")["rule_index"] == 20000
