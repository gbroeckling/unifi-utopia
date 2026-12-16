"""The local-only range on a real Home Assistant: the controller's range rule read and shown, the devices it cuts
off counted as contained, problem devices offered, and an approved move done end to end through the panel's
commands, with the old and new IP in the notification.

Run on their own, like test_setup_reload.py:  pytest tests_ha

The controller is a stand-in for a real one (two WAN_OUT rules: accept the NAS, drop 192.168.2.0/24).
Nothing on the network is contacted: port scans, ONVIF and the miner check are replaced too.
"""
from __future__ import annotations

import sys
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

pytest.importorskip("pytest_homeassistant_custom_component")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import custom_components  # noqa: E402

if str(ROOT / "custom_components") not in list(custom_components.__path__):
    custom_components.__path__.insert(0, str(ROOT / "custom_components"))

from pytest_homeassistant_custom_component.common import MockConfigEntry  # noqa: E402

DOMAIN = "unifi_utopia"
CAM_IN = "00:11:22:00:00:d8"      # a camera already on .2.80
NAS = "aa:00:00:00:02:45"
CAM_OUT = "00:11:22:00:00:a1"     # a Hikvision camera still on the main range
PLUG = "68:57:2d:00:00:01"        # a Tuya plug on Wi-Fi

RULES = [
    {"_id": "r1", "name": "Allow UNAS-2 internet (192.168.2.245)", "enabled": True, "ruleset": "WAN_OUT",
     "rule_index": 20000, "action": "accept", "protocol": "all", "src_address": "192.168.2.245"},
    {"_id": "r2", "name": "Block 192.168.2.x from internet (local-only)", "enabled": True, "ruleset": "WAN_OUT",
     "rule_index": 20001, "action": "drop", "protocol": "all", "src_address": "192.168.2.0/24"},
]


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield


@pytest.fixture
def controller(hass, tmp_path):
    hass.config.config_dir = str(tmp_path)
    hass.config.components.update({"zeroconf"})          # http comes from hass_ws_client
    state = {
        "clients": [
            {"mac": CAM_IN, "ip": "192.168.2.80", "hostname": "IPC", "oui": "Hikvision", "is_wired": True},
            {"mac": NAS, "ip": "192.168.2.245", "hostname": "UNAS-2", "oui": "Ubiquiti", "is_wired": True},
            {"mac": CAM_OUT, "ip": "192.168.1.60", "hostname": "IPC", "oui": "Hikvision", "is_wired": True},
            {"mac": PLUG, "ip": "192.168.3.40", "hostname": "SmartLife-plug", "oui": "Tuya", "is_wired": False},
            # In the range, but with a global IPv6 address the IPv4 rule doesn't stop.
            {"mac": "aa:00:00:00:00:66", "ip": "192.168.2.66", "hostname": "esp-v6", "oui": "Espressif",
             "is_wired": False, "ipv6_addresses": ["fe80::1", "2001:db8::66"]},
        ],
        "users": [
            {"_id": "u-in", "mac": CAM_IN, "use_fixedip": True, "fixed_ip": "192.168.2.80"},
            {"_id": "u-nas", "mac": NAS, "use_fixedip": True, "fixed_ip": "192.168.2.245"},
            {"_id": "u-out", "mac": CAM_OUT, "use_fixedip": False},
            {"_id": "u-plug", "mac": PLUG, "use_fixedip": False},
        ],
        "rules": RULES,
        "calls": [],
        "traffic_rules": [],
    }

    async def set_fixed_ip(self, user_id, ip):
        state["calls"].append(("reserve", user_id, ip))

    async def reconnect(self, mac):
        state["calls"].append(("kick", mac))

    async def create_traffic_rule(self, rule):
        state["calls"].append(("block", rule["description"]))
        return {"_id": "t1"}

    api = "custom_components.unifi_utopia.unifi_api.UniFiApi."
    with ExitStack() as stack:
        for target, new in (
            (api + "login", AsyncMock()),
            (api + "get_clients", AsyncMock(side_effect=lambda: [dict(c) for c in state["clients"]])),
            (api + "get_devices", AsyncMock(return_value=[])),
            (api + "get_events", AsyncMock(return_value=[])),
            (api + "check_health", AsyncMock(return_value={"connection_ok": True})),
            (api + "get_dpi_stats", AsyncMock(return_value=[])),
            (api + "get_firewall_rules", AsyncMock(side_effect=lambda: state["rules"])),
            (api + "get_firewall_groups", AsyncMock(return_value=[])),
            (api + "get_firewall_policies", AsyncMock(return_value=[])),
            (api + "get_firewall_zones", AsyncMock(return_value=[])),
            (api + "get_all_users", AsyncMock(side_effect=lambda: state["users"])),
            (api + "get_user_by_mac", AsyncMock(side_effect=lambda mac: next(
                (u for u in state["users"] if u["mac"] == mac), None))),
            (api + "get_networks", AsyncMock(return_value=[{"name": "LAN", "ip_subnet": "192.168.1.1/22"}])),
            (api + "get_traffic_rules", AsyncMock(side_effect=lambda: state["traffic_rules"])),
            (api + "create_traffic_rule", create_traffic_rule),
            (api + "set_fixed_ip", set_fixed_ip),
            (api + "reconnect_client", reconnect),
            (api + "get_system_log", AsyncMock(return_value=[])),
            (api + "get_hourly_traffic", AsyncMock(return_value=[])),
            (api + "get_rogue_aps", AsyncMock(return_value=[])),
            (api + "get_traffic_flows", AsyncMock(return_value=[])),
            ("custom_components.unifi_utopia.port_scanner.PortScanner.scan_multiple", AsyncMock(return_value=[])),
            ("custom_components.unifi_utopia.onvif_probe.OnvifProbe.discover_and_probe_all", AsyncMock(return_value=[])),
            ("custom_components.unifi_utopia.onvif_probe.OnvifProbe.probe_ip", AsyncMock(return_value={})),
            ("custom_components.unifi_utopia.miners.MinerTracker.async_update", AsyncMock(return_value=[])),
            ("custom_components.unifi_utopia.vuln.KevFeed.start", None),
            ("custom_components.unifi_utopia.vuln.KevFeed.async_load", AsyncMock()),
            ("custom_components.unifi_utopia.usage_report.ReportManager.start", None),
        ):
            stack.enter_context(patch(target, new) if new is not None else patch(target))
        yield state


async def set_up(hass) -> MockConfigEntry:
    entry = MockConfigEntry(domain=DOMAIN, title="UniFi Utopia (192.0.2.1)",
                            data={"host": "192.0.2.1", "username": "u", "password": "p"})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def ws(client, n: int, type_: str, **kw) -> dict:
    await client.send_json({"id": n, "type": f"{DOMAIN}/{type_}", **kw})
    msg = await client.receive_json()
    assert msg["success"], msg
    return msg["result"]


async def test_the_range_rule_is_read_and_moves_go_through_it(hass, hass_ws_client, controller):
    client = await hass_ws_client(hass)
    entry = await set_up(hass)
    coord = hass.data[DOMAIN][entry.entry_id]["coordinator"]

    # Contained: the camera in .2 (by the range rule), not the NAS (its exception), not the camera outside.
    assert coord.data.contained_by == {CAM_IN: "Block 192.168.2.x from internet (local-only)"}
    cam = coord.data.enrich_client(coord.data.client_by_mac(CAM_IN))
    assert cam["containment"] == "quiet" and cam["contained_by"].startswith("Block 192.168.2.x")
    assert "Camera can reach the internet (not local-only)" not in cam["suspicion_flags"]
    out = coord.data.enrich_client(coord.data.client_by_mac(CAM_OUT))
    assert out["containment"] is None and "Camera can reach the internet (not local-only)" in out["suspicion_flags"]

    st = await ws(client, 1, "localnet_status")
    rr = st["range_rule"]
    assert (rr["name"], rr["rule_index"], rr["cidr"]) == ("Block 192.168.2.x from internet (local-only)", 20001,
                                                          "192.168.2.0/24")
    assert [e["address"] for e in rr["exceptions"]] == ["192.168.2.245"]
    assert [c["mac"] for c in rr["covered"]] == [CAM_IN]
    assert st["create_rule"]["possible"] is False
    cands = {c["mac"]: c for c in st["candidates"]}
    assert CAM_IN not in cands and NAS not in cands
    assert cands[CAM_OUT]["target_ip"] == "192.168.2.30"

    # Never a device already in the range.
    plan = await ws(client, 2, "localnet_plan", mac=CAM_IN)
    assert plan["refuse"] == "already_local"

    # The plug: reserved, kicked, then the controller sees it on its new address.
    plan = await ws(client, 3, "localnet_plan", mac=PLUG)
    assert plan["ok"] and plan["target_ip"] == "192.168.2.101" and plan["needs_login"] is False
    r = await ws(client, 4, "localnet_move", mac=PLUG)
    await hass.async_block_till_done()
    assert r["ok"] and controller["calls"] == [("reserve", "u-plug", "192.168.2.101"), ("kick", PLUG)]
    next(c for c in controller["clients"] if c["mac"] == PLUG)["ip"] = "192.168.2.101"
    await coord.async_refresh()
    await hass.async_block_till_done()
    st = await ws(client, 5, "localnet_status")
    move = st["moves"][PLUG]
    assert (move["status"], move["old_ip"], move["new_ip"]) == ("done", "192.168.3.40", "192.168.2.101")
    assert move["contained_by"].startswith("Block 192.168.2.x") and "before" not in move
    assert ("block", f"UB: {PLUG} local-only") not in controller["calls"]          # the range rule covers it
    note = hass.states.get(f"persistent_notification.{DOMAIN}_move_{PLUG.replace(':', '')}")
    if note is None:   # older Home Assistant keeps notifications out of the state machine
        from homeassistant.components import persistent_notification
        notes = persistent_notification._async_get_or_create_notifications(hass)
        note_text = notes[f"{DOMAIN}_move_{PLUG.replace(':', '')}"]["message"]
    else:
        note_text = note.attributes["message"]
    assert "192.168.3.40" in note_text and "192.168.2.101" in note_text


async def test_without_a_range_rule_it_offers_one_with_the_nas_as_exception(hass, hass_ws_client, controller):
    controller["rules"] = []
    client = await hass_ws_client(hass)
    await set_up(hass)
    st = await ws(client, 1, "localnet_status")
    assert st["range_rule"] is None and st["create_rule"]["possible"] is True
    assert [s["ip"] for s in st["create_rule"]["suggested_exceptions"]] == ["192.168.2.245"]
