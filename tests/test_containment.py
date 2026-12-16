"""Devices the range rule cuts off count as contained: suspicion flag 13, the camera advice and the security log
go by that, not by the network's name."""
from __future__ import annotations

from custom_components.unifi_utopia.insights import security_events, summarize_flows
from custom_components.unifi_utopia.recommendations import generate_network_recommendations, generate_recommendations
from custom_components.unifi_utopia.suspicious_traffic import analyze_all_clients, analyze_client

FLAG = "Camera can reach the internet (not local-only)"
# A camera by vendor, on the one flat network the guide recommends.
CAM = {"mac": "00:11:22:00:00:a0", "hostname": "IPC", "oui": "Hikvision", "network": "LAN"}


def flags(client, **kw):
    return analyze_client(client, now_ts=0, store_state="trusted", **kw)["flags"]


def test_flag_13_goes_by_containment_and_address_not_network_name():
    assert FLAG in flags({**CAM, "ip": "192.168.1.18"})
    assert FLAG not in flags({**CAM, "ip": "192.168.2.73"})                       # in the local-only range
    assert FLAG not in flags({**CAM, "ip": "192.168.1.18"}, contained=True)       # cut off by a rule
    assert FLAG not in flags({**CAM, "ip": "10.0.2.73"}, local_prefix="10.0.2")
    # A network called "IoT" doesn't make a camera that can reach the internet safe any more.
    assert FLAG in flags({**CAM, "ip": "192.168.1.18", "network": "IoT"})


def test_analyze_all_clients_passes_containment_through():
    out = analyze_all_clients([{**CAM, "ip": "192.168.1.18"}], now_ts=0, contained={"00:11:22:00:00:a0"})
    assert FLAG not in out["00:11:22:00:00:a0"]["flags"]


def test_camera_advice_skips_contained_cameras():
    base = {"mac": CAM["mac"], "ip": "192.168.1.18", "is_camera": True}
    titles = [r["title"] for r in generate_recommendations(base)]
    assert "Camera on main network — not isolated" in titles
    titles = [r["title"] for r in generate_recommendations({**base, "containment": "quiet"})]
    assert "Camera on main network — not isolated" not in titles
    net = generate_network_recommendations([{**base, "containment": "holding"}], firewall_exists=True)
    assert not any("on main network" in r["title"] for r in net)


RANGE_RULE = "block 192.168.2.x from internet (local-only)"


def log_entry(rule):
    return {"category": "SECURITY", "key": "BLOCK", "timestamp": 1, "message_raw": "{SRC_CLIENT} was blocked",
            "parameters": {"SRC_CLIENT": {"id": "00:11:22:00:00:D8", "name": "Cam"}, "TRIGGER": {"name": rule}}}


def test_blocks_by_the_range_rule_are_ours_not_threats():
    ev = security_events([log_entry("Block 192.168.2.x from internet (local-only)"), log_entry("UB: 00:88 local-only"),
                          log_entry("IPS: ET Malware")], {RANGE_RULE})
    assert [e["ours"] for e in ev] == [True, True, False]
    # Without the range rule's name, 0.4.3's behaviour: only "UB:" counts.
    assert [e["ours"] for e in security_events([log_entry("Block 192.168.2.x from internet (local-only)")])] == [False]


def test_flows_blocked_by_the_range_rule_count_as_ours():
    flows = [{"action": "blocked", "count": 3, "destination": {"ip": "47.1.1.1", "port": 34567},
              "policies": [{"name": "Block 192.168.2.x from internet (local-only)"}]}]
    assert summarize_flows(flows, {RANGE_RULE})["blocked_by_our_rule"] == 3
    assert summarize_flows(flows)["blocked_by_our_rule"] == 0
