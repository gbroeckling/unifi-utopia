"""Problem devices and moving them into the local-only range: never a device already there, a reservation it was
meant to have, DHCP and static cameras (ONVIF, XMEye's DVRIP), a refused login, a camera that can't be reached
afterwards, and Put back."""
from __future__ import annotations

import time

import pytest

from custom_components.unifi_utopia import camera_net as cn
from custom_components.unifi_utopia import device_move as dm
from custom_components.unifi_utopia.firewall_rules import parse_firewall_rules, rule_for_range, blocking_rule
from custom_components.unifi_utopia.local_network import LocalNetworkManager

LAN = [{"name": "LAN", "ip_subnet": "192.168.1.1/22"}]
RANGE_RULES = [
    {"_id": "r1", "name": "Allow UNAS-2 internet (192.168.2.245)", "enabled": True, "ruleset": "WAN_OUT",
     "rule_index": 20000, "action": "accept", "protocol": "all", "src_address": "192.168.2.245"},
    {"_id": "r2", "name": "Block 192.168.2.x from internet (local-only)", "enabled": True, "ruleset": "WAN_OUT",
     "rule_index": 20001, "action": "drop", "protocol": "all", "src_address": "192.168.2.0/24"},
]

WIFI_CAM = "00:11:22:00:00:30"     # Wi-Fi, DHCP, has a .2.87 reservation but stays on .3.216
XMEYE_CAM = "00:11:22:00:00:c9"    # XMEye, wired, static
AXIS = "00:11:22:00:00:f6"        # ONVIF, wired, static
PLUG = "aa:bb:cc:00:00:01"        # Tuya plug, Wi-Fi, DHCP


def client(mac, ip, **kw):
    return {"mac": mac, "ip": ip, "is_wired": kw.pop("wired", True), **kw}


def device(c, **kw):
    """What enrich_client gives the mover."""
    return {"mac": c["mac"], "ip": c["ip"], "name": kw.pop("name", c["mac"][-5:]), "wired": c["is_wired"],
            "category": kw.pop("category", "camera"), "category_label": "Cameras", "is_camera": True,
            "vendor": kw.pop("vendor", ""), "containment": None, "state": "new", **kw}


class Data:
    def __init__(self, clients, devices):
        self.clients = clients
        self._dev = {d["mac"]: d for d in devices}

    def client_by_mac(self, mac):
        return next((c for c in self.clients if c["mac"] == mac.lower()), None)

    def enrich_client(self, c):
        return dict(self._dev[c["mac"]], ip=c["ip"])

    def all_clients_enriched(self):
        return [self.enrich_client(c) for c in self.clients]


class Store:
    def __init__(self):
        self.changes = []

    async def record_ip_change(self, mac, old, new, kind):
        self.changes.append((mac, old, new, kind))


class Coordinator:
    config_entry = None

    def __init__(self, data, users, rules=RANGE_RULES):
        self.data = data
        self.users = users
        self.networks = LAN
        self.firewall = parse_firewall_rules(rules)
        self.range_rule = rule_for_range(self.firewall, "192.168.2.0/24")
        self.store = Store()
        self.updates = 0

    def cut_off_by(self, mac, ip, network_id=None, ipv6=None):
        r = blocking_rule(self.firewall, ip, mac)
        return r.name if r else ""

    def async_update_listeners(self):
        self.updates += 1


class Api:
    def __init__(self, users):
        self.users = users
        self.calls = []
        self.traffic_rules = []

    async def get_user_by_mac(self, mac):
        return next((u for u in self.users if u["mac"] == mac), None)

    async def set_fixed_ip(self, user_id, ip):
        self.calls.append(("reserve", user_id, ip))

    async def clear_fixed_ip(self, user_id):
        self.calls.append(("clear", user_id))

    async def reconnect_client(self, mac):
        self.calls.append(("kick", mac))

    async def get_traffic_rules(self):
        return self.traffic_rules

    async def create_traffic_rule(self, rule):
        self.traffic_rules.append(dict(rule, _id=f"t{len(self.traffic_rules)}"))
        self.calls.append(("block", rule["target_devices"][0]["client_mac"]))
        return self.traffic_rules[-1]

    async def delete_traffic_rule(self, rule_id):
        self.traffic_rules = [r for r in self.traffic_rules if r["_id"] != rule_id]
        self.calls.append(("unblock", rule_id))


class Onvif:
    def __init__(self, urls):
        self.urls = urls

    def result_for(self, mac, ip):
        return {"service_url": self.urls[mac]} if mac in self.urls else None

    def known_for(self, mac):
        return None


class Scanner:
    def __init__(self, ports):
        self.ports = ports

    def get_result(self, mac):
        return {"open_ports": self.ports.get(mac, [])}


class Camera:
    """One camera's ONVIF and DVRIP, as camera_net would reach them. Records what's done to it."""

    def __init__(self, ip, prefix=22, gateway="192.168.1.1", dhcp=False, password="pw", dvrip_refuses=False,
                 onvif_keeps_24=False):
        self.net = cn.NetSettings(ip=ip, prefix=prefix, gateway=gateway, dns=["192.168.1.1"], dhcp=dhcp, token="eth0")
        self.password = password
        self.dvrip_refuses = dvrip_refuses
        self.onvif_keeps_24 = onvif_keeps_24
        self.log = []
        self.reachable = True
        self.logins = 0
        self.dvrip_broken = False       # answers, but not with a change (not a login refusal)


@pytest.fixture
def cams(monkeypatch):
    by_ip: dict[str, Camera] = {}

    class FakeOnvif:
        def __init__(self, session, url, username, password):
            self.cam = by_ip.get(url.split("//")[1].split(":")[0].split("/")[0])
            self.password = password

        def _check(self):
            if self.cam is None or not self.cam.reachable:
                raise cn.CameraNetError("no answer")
            self.cam.logins += 1
            if self.password != self.cam.password:
                raise cn.LoginRefused("NotAuthorized")

        async def get_network(self):
            self._check()
            self.cam.log.append("get")
            return cn.NetSettings(**vars(self.cam.net))

        async def set_network(self, ip, prefix, gateway, dns):
            self._check()
            self.cam.log.append(("onvif_set", ip, prefix, gateway))
            self.cam.net = cn.NetSettings(ip=ip, prefix=24 if self.cam.onvif_keeps_24 else prefix, gateway=gateway,
                                          dns=dns, dhcp=False, token="eth0")
            by_ip[ip] = self.cam
            return False

        async def set_dhcp(self):
            self._check()
            self.cam.log.append("onvif_dhcp")
            return False

        async def reboot(self):
            self._check()
            self.cam.log.append("reboot")

    async def dvrip_set_network(host, username, password, *, ip, prefix, gateway, **kw):
        cam = by_ip.get(host)
        if cam is None:
            raise cn.CameraNetError("no answer")
        cam.logins += 1
        if cam.dvrip_refuses or password != cam.password:
            raise cn.LoginRefused("Ret 203")
        if cam.dvrip_broken:
            raise cn.CameraNetError("Ret 101")
        cam.log.append(("dvrip_set", ip, prefix, gateway))
        cam.net = cn.NetSettings(ip=ip, prefix=prefix, gateway=gateway, dns=cam.net.dns, dhcp=False, token="eth0")
        by_ip[ip] = cam

    monkeypatch.setattr(cn, "OnvifNet", FakeOnvif)
    monkeypatch.setattr(cn, "dvrip_set_network", dvrip_set_network)
    return by_ip


class World:
    """A real network, cut down to what a move touches."""

    def __init__(self, hass, monkeypatch, rules=RANGE_RULES):
        self.clients = [
            client(WIFI_CAM, "192.168.3.216", wired=False),
            client(XMEYE_CAM, "192.168.1.191"),
            client(AXIS, "192.168.1.54"),
            client(PLUG, "192.168.3.40", wired=False),
            client("aa:00:00:00:00:80", "192.168.2.80"),          # a camera already in the range
            client("aa:00:00:00:02:45", "192.168.2.245"),         # the NAS
        ]
        self.devices = [
            device(self.clients[0], name="Wi-Fi cam"),
            device(self.clients[1], name="XMEye cam", vendor="Hangzhou Xiongmai"),
            device(self.clients[2], name="Cam5 (Axis)", vendor="Axis"),
            device(self.clients[3], name="Tuya plug", category="iot", is_camera=False,
                   home_automation={"tier": "cloud_local", "brand": "Tuya / Smart Life"}),
            device(self.clients[4], name="Porch", containment="quiet"),
            device(self.clients[5], name="UNAS-2", category="nas", is_camera=False),
        ]
        self.users = [
            {"_id": "u-wifi", "mac": WIFI_CAM, "use_fixedip": True, "fixed_ip": "192.168.2.87"},
            {"_id": "u-south", "mac": XMEYE_CAM, "use_fixedip": True, "fixed_ip": "192.168.2.78"},
            {"_id": "u-axis", "mac": AXIS, "use_fixedip": False, "fixed_ip": ""},
            {"_id": "u-plug", "mac": PLUG, "use_fixedip": False},
            {"_id": "u-80", "mac": "aa:00:00:00:00:80", "use_fixedip": True, "fixed_ip": "192.168.2.80"},
            {"_id": "u-245", "mac": "aa:00:00:00:02:45", "use_fixedip": True, "fixed_ip": "192.168.2.245"},
        ]
        self.hass = hass
        self.fired = []
        hass.bus.async_fire = lambda event, data: self.fired.append((event, data))
        self.api = Api(self.users)
        self.coord = Coordinator(Data(self.clients, self.devices), self.users, rules)
        self.local = LocalNetworkManager(hass)
        self.logins = dm.Logins(hass)
        self.notes = []
        monkeypatch.setattr(dm.Mover, "_notify", lambda s, mac, what, msg: self.notes.append((mac, what, msg)))
        self.mover = dm.Mover(hass, self.api, self.local, self.coord, self.logins,
                              onvif=Onvif({XMEYE_CAM: "http://192.168.1.191:8899/onvif/device_service",
                                           AXIS: "http://192.168.1.54/onvif/device_service",
                                           WIFI_CAM: "http://192.168.3.216:10080/onvif/device_service"}),
                              scanner=Scanner({XMEYE_CAM: [80, 554, 8899, 34567]}), session=object())

    def appears(self, mac, ip):
        next(c for c in self.clients if c["mac"] == mac)["ip"] = ip

    async def poll(self):
        await self.mover.on_poll(self.coord.data)
        await self.hass.async_block_till_done()


@pytest.fixture
def world(hass, monkeypatch, cams):
    return World(hass, monkeypatch)


def test_candidates(world):
    found = {c["mac"]: c for c in world.mover.candidates()}
    # Never anything already in the range, never the NAS.
    assert set(found) == {WIFI_CAM, XMEYE_CAM, AXIS, PLUG}
    assert found[WIFI_CAM]["reasons"][0] == "Has a 192.168.2.87 reservation but is still on 192.168.3.216"
    assert found[WIFI_CAM]["target_ip"] == "192.168.2.87"         # the address it was meant to have
    assert found[XMEYE_CAM]["target_ip"] == "192.168.2.78"
    assert found[AXIS]["priority"] == "high" and found[AXIS]["target_ip"] == "192.168.2.30"
    assert found[PLUG]["priority"] == "low" and found[PLUG]["target_ip"] == "192.168.2.101"
    assert "Tuya" in found[PLUG]["reasons"][0]


def test_contained_devices_only_count_with_a_reservation_they_havent_moved_to():
    devs = [{"mac": "a", "ip": "192.168.1.5", "is_camera": True, "containment": "quiet", "category": "camera"},
            {"mac": "b", "ip": "192.168.1.6", "is_camera": True, "containment": "quiet", "category": "camera"},
            {"mac": "c", "ip": "192.168.1.7", "category": "computer", "containment": None,
             "phone_home": {"clouds": {"Tuya / Smart Life": 3}}},
            {"mac": "d", "ip": "192.168.1.8", "category": "unknown", "containment": None,
             "vulns": {"findings": [{"cve": "CVE-2017-7921", "status": "affected"}], "firmware_age_years": 7}}]
    found = dm.find_candidates(devs, lambda ip: ip.startswith("192.168.2."), {"b": "192.168.2.90"})
    assert [c["mac"] for c in found] == ["b", "d"]
    assert found[1]["reasons"] == ["Firmware with known exploited flaws (CVE-2017-7921)", "Firmware is 7 years old"]


async def test_never_moves_a_device_already_in_the_range(world):
    plan = await world.mover.plan("AA:00:00:00:00:80")
    assert not plan["ok"] and plan["refuse"] == "already_local"
    result = await world.mover.start("aa:00:00:00:00:80")
    assert not result["ok"] and world.api.calls == []


async def test_a_wifi_device_on_dhcp_is_reserved_kicked_and_shows_old_and_new(world):
    r = await world.mover.start(PLUG)
    await world.hass.async_block_till_done()
    assert r["ok"] and (r["old_ip"], r["new_ip"]) == ("192.168.3.40", "192.168.2.101")
    assert world.api.calls == [("reserve", "u-plug", "192.168.2.101"), ("kick", PLUG)]
    assert world.mover.moves[PLUG]["status"] == "waiting" and world.mover.moves[PLUG]["method"] == "dhcp_reconnect"
    # Next poll, the controller sees it on its new address.
    world.appears(PLUG, "192.168.2.101")
    await world.poll()
    rec = world.mover.moves[PLUG]
    assert rec["status"] == "done" and rec["contained_by"] == "Block 192.168.2.x from internet (local-only)"
    assert ("block", PLUG) not in world.api.calls                   # the range rule covers it
    assert world.notes[-1][0] == PLUG and "192.168.3.40" in world.notes[-1][2] and "192.168.2.101" in world.notes[-1][2]
    assert world.fired == [("unifi_utopia_device_moved", {"mac": PLUG, "name": "Tuya plug",
                                                          "old_ip": "192.168.3.40", "new_ip": "192.168.2.101"})]
    assert world.local.assignments[PLUG]["ip"] == "192.168.2.101"
    assert world.coord.store.changes == [(PLUG, "192.168.3.40", "192.168.2.101", "local_only_move")]
    assert "before" not in world.mover.public_moves()[PLUG]


async def test_a_wifi_camera_keeps_its_reservation_and_waits_for_renewal_without_a_login(world, monkeypatch):
    await world.mover.start(WIFI_CAM)
    await world.hass.async_block_till_done()
    assert world.api.calls == [("reserve", "u-wifi", "192.168.2.87"), ("kick", WIFI_CAM)]
    # It reconnects but keeps .3.216: after the wait it says why, and doesn't fail.
    world.mover.moves[WIFI_CAM]["deadline"] = time.time() - 1
    await world.poll()
    rec = world.mover.moves[WIFI_CAM]
    assert rec["status"] == "waiting" and "still on 192.168.3.216" in rec["message"]
    assert "camera login" in rec["message"]


async def test_a_static_camera_is_changed_on_the_camera_and_its_login_saved(world, cams):
    cams["192.168.1.54"] = Camera("192.168.1.54", prefix=24, gateway="192.168.1.1")
    r = await world.mover.start(AXIS, "admin", "pw")
    await world.hass.async_block_till_done()
    assert r["ok"]
    cam = cams["192.168.1.54"]
    # The LAN's real mask (/22) and gateway, and the matching reservation.
    assert ("onvif_set", "192.168.2.30", 22, "192.168.1.1") in cam.log
    assert world.api.calls == [("reserve", "u-axis", "192.168.2.30")]
    assert world.logins.get(AXIS) == ("admin", "pw") and world.mover.moves[AXIS]["method"] == "static_onvif"
    world.appears(AXIS, "192.168.2.30")
    await world.poll()
    assert world.mover.moves[AXIS]["status"] == "done"
    # Put back: the old static address on the camera, and the reservation cleared (it had none).
    r = await world.mover.put_back(AXIS)
    await world.hass.async_block_till_done()
    assert r["ok"] and world.mover.moves[AXIS]["status"] == "put_back"
    assert cam.log[-1] == ("onvif_set", "192.168.1.54", 24, "192.168.1.1")
    assert world.api.calls[-1] == ("clear", "u-axis") and AXIS not in world.local.assignments


async def test_a_refused_login_stops_with_nothing_changed(world, cams):
    cams["192.168.1.54"] = Camera("192.168.1.54")
    await world.mover.start(AXIS, "admin", "wrong")
    await world.hass.async_block_till_done()
    rec = world.mover.moves[AXIS]
    assert rec["status"] == "failed" and "refused" in rec["message"]
    assert world.api.calls == [] and cams["192.168.1.54"].logins == 1 and not world.logins.has(AXIS)
    assert not rec["can_put_back"]


async def test_xmeye_goes_over_dvrip_first(world, cams):
    cams["192.168.1.191"] = Camera("192.168.1.191", prefix=24, onvif_keeps_24=True)
    await world.mover.start(XMEYE_CAM, "admin", "pw")
    await world.hass.async_block_till_done()
    cam = cams["192.168.1.191"]
    assert ("dvrip_set", "192.168.2.78", 22, "192.168.1.1") in cam.log
    assert not any(e[0] == "onvif_set" for e in cam.log if isinstance(e, tuple))
    world.appears(XMEYE_CAM, "192.168.2.78")
    await world.poll()
    assert world.mover.moves[XMEYE_CAM]["status"] == "done"


async def test_xmeye_that_refuses_dvrip_falls_back_to_onvif_after_one_try(world, cams):
    cams["192.168.1.191"] = Camera("192.168.1.191", dvrip_refuses=True)
    await world.mover.start(XMEYE_CAM, "admin", "pw")
    await world.hass.async_block_till_done()
    cam = cams["192.168.1.191"]
    assert ("onvif_set", "192.168.2.78", 22, "192.168.1.1") in cam.log
    assert cam.logins == 3          # ONVIF read, one DVRIP try, ONVIF set


async def test_a_camera_left_on_24_says_how_to_reach_it(world, cams, monkeypatch):
    monkeypatch.setattr(dm, "READBACK_TRIES", 1)
    cams["192.168.1.54"] = Camera("192.168.1.54", onvif_keeps_24=True)
    await world.mover.start(AXIS, "admin", "pw")
    await world.hass.async_block_till_done()
    cams["192.168.1.54"].reachable = False          # stuck on /24: Home Assistant can't talk to it
    world.appears(AXIS, "192.168.2.30")
    await world.poll()
    rec = world.mover.moves[AXIS]
    assert rec["status"] == "failed" and rec["unreachable"]["mac"] == AXIS
    assert rec["unreachable"]["expected_ip"] == "192.168.2.30" and "255.255.252.0" in rec["unreachable"]["how"]
    assert "can't reach" in world.notes[-1][2]


async def test_without_a_range_rule_it_gets_its_own_rule_and_put_back_removes_it(hass, monkeypatch, cams):
    w = World(hass, monkeypatch, rules=[])
    await w.mover.start(PLUG)
    await hass.async_block_till_done()
    w.appears(PLUG, "192.168.2.101")
    await w.poll()
    rec = w.mover.moves[PLUG]
    assert rec["status"] == "done" and ("block", PLUG) in w.api.calls and "own rule" in rec["contained_by"]
    await w.mover.put_back(PLUG)
    await hass.async_block_till_done()
    assert ("unblock", "t0") in w.api.calls and ("clear", "u-plug") in w.api.calls
    assert w.api.calls[-1] == ("kick", PLUG) and w.mover.moves[PLUG]["status"] == "put_back"


async def test_put_back_restores_a_reservation_it_had(world):
    await world.mover.start(WIFI_CAM)
    await world.hass.async_block_till_done()
    world.appears(WIFI_CAM, "192.168.2.87")
    await world.poll()
    await world.mover.put_back(WIFI_CAM)
    await world.hass.async_block_till_done()
    assert ("reserve", "u-wifi", "192.168.2.87") == world.api.calls[-2]    # what it had before the move


# ── what the review of 0.4.4 found ────────────────────────────────────────────


async def test_two_moves_close_together_never_get_the_same_address(world):
    # The controller's reservations are read every few minutes; the first move's isn't there yet.
    world.devices.append(device(client("aa:bb:cc:00:00:02", "192.168.3.41", wired=False), name="Plug 2",
                                category="iot", is_camera=False,
                                home_automation={"tier": "cloud_local", "brand": "Tuya"}))
    world.clients.append(next(c for c in [client("aa:bb:cc:00:00:02", "192.168.3.41", wired=False)]))
    world.users.append({"_id": "u-plug2", "mac": "aa:bb:cc:00:00:02", "use_fixedip": False})
    world.coord.data = Data(world.clients, world.devices)
    a = await world.mover.start(PLUG)
    b = await world.mover.start("aa:bb:cc:00:00:02")
    assert a["new_ip"] == "192.168.2.101" and b["new_ip"] == "192.168.2.102"


async def test_a_static_camera_isnt_changed_when_the_network_is_unknown(world, cams):
    cams["192.168.1.54"] = Camera("192.168.1.54")
    world.coord.networks = []                                 # couldn't be read
    await world.mover.start(AXIS, "admin", "pw")
    await world.hass.async_block_till_done()
    rec = world.mover.moves[AXIS]
    assert rec["status"] == "failed" and "mask" in rec["message"]
    assert world.api.calls == [] and not any(isinstance(e, tuple) for e in cams["192.168.1.54"].log)


async def test_its_reservation_in_the_range_isnt_used_when_another_device_is_on_it(world):
    world.clients.append(client("aa:00:00:00:00:87", "192.168.2.87"))
    world.devices.append(device(world.clients[-1], name="someone else", containment="quiet"))
    world.coord.data = Data(world.clients, world.devices)
    plan = await world.mover.plan(WIFI_CAM)
    assert plan["target_ip"] != "192.168.2.87"


async def test_a_failed_move_must_be_put_back_before_moving_again(world):
    async def broken(mac):
        raise RuntimeError("controller said no")
    world.api.reconnect_client = broken
    await world.mover.start(PLUG)
    await world.hass.async_block_till_done()
    assert world.mover.moves[PLUG]["status"] == "failed" and world.mover.moves[PLUG]["can_put_back"]
    assert PLUG not in {c["mac"] for c in world.mover.candidates()}
    plan = await world.mover.plan(PLUG)
    assert not plan["ok"] and "Put it back first" in plan["message"]


async def test_a_move_cut_short_by_a_restart_doesnt_stay_moving(world):
    world.mover.moves[PLUG] = {"mac": PLUG, "status": "moving", "old_ip": "192.168.3.40", "new_ip": "192.168.2.101",
                               "can_put_back": True}
    await world.poll()
    rec = world.mover.moves[PLUG]
    assert rec["status"] == "failed" and "restarted" in rec["message"] and "Put back" in rec["message"]


async def test_read_back_stops_at_the_first_refused_login(world, cams):
    cams["192.168.1.54"] = Camera("192.168.1.54")
    await world.mover.start(AXIS, "admin", "pw")
    await world.hass.async_block_till_done()
    cams["192.168.1.54"].password = "changed"
    before = cams["192.168.1.54"].logins
    world.appears(AXIS, "192.168.2.30")
    await world.poll()
    assert cams["192.168.1.54"].logins == before + 1 and not world.logins.has(AXIS)
    assert "refused" in world.mover.moves[AXIS]["message"]


async def test_dvrip_that_refused_once_is_never_tried_again_with_that_login(world, cams):
    cams["192.168.1.191"] = Camera("192.168.1.191", dvrip_refuses=True, onvif_keeps_24=True)
    await world.mover.start(XMEYE_CAM, "admin", "pw")
    await world.hass.async_block_till_done()
    assert world.logins.dvrip_refused(XMEYE_CAM)
    logins = cams["192.168.1.191"].logins                       # ONVIF read, one DVRIP try, ONVIF set
    world.appears(XMEYE_CAM, "192.168.2.78")
    await world.poll()
    # The read-back finds /24 but doesn't try DVRIP again to fix it.
    assert cams["192.168.1.191"].logins == logins + 1
    assert world.mover.moves[XMEYE_CAM]["status"] == "failed" and "/24" in world.mover.moves[XMEYE_CAM]["message"]


async def test_put_back_saves_a_login_only_once_the_camera_takes_it(world, cams):
    cams["192.168.1.54"] = Camera("192.168.1.54")
    await world.mover.start(AXIS, "admin", "pw")
    await world.hass.async_block_till_done()
    world.appears(AXIS, "192.168.2.30")
    await world.poll()
    await world.logins.forget(AXIS)
    assert world.mover.public_moves()[AXIS]["needs_login"] is True
    r = await world.mover.put_back(AXIS)
    assert not r["ok"] and "login" in r["error"]
    await world.mover.put_back(AXIS, "admin", "wrong")
    await world.hass.async_block_till_done()
    assert world.mover.moves[AXIS]["status"] == "failed" and not world.logins.has(AXIS)
    await world.mover.put_back(AXIS, "admin", "pw")
    await world.hass.async_block_till_done()
    assert world.mover.moves[AXIS]["status"] == "put_back" and world.logins.get(AXIS) == ("admin", "pw")


async def test_a_refused_saved_login_on_put_back_is_forgotten(world, cams):
    cams["192.168.1.54"] = Camera("192.168.1.54")
    await world.mover.start(AXIS, "admin", "pw")
    await world.hass.async_block_till_done()
    world.appears(AXIS, "192.168.2.30")
    await world.poll()
    cams["192.168.1.54"].password = "changed"
    await world.mover.put_back(AXIS)
    await world.hass.async_block_till_done()
    assert world.mover.moves[AXIS]["status"] == "failed" and not world.logins.has(AXIS)


async def test_remove_only_forgets_utopias_record(world):
    world.local._assignments = {"aa:00:00:00:00:80": {"ip": "192.168.2.80"}}
    r = await world.local.remove_assignment(world.api, "aa:00:00:00:00:80")
    assert r["ok"] and world.api.calls == [] and world.local.assignments == {}
    await world.mover.start(PLUG)
    await world.hass.async_block_till_done()
    world.appears(PLUG, "192.168.2.101")
    await world.poll()
    r = await world.local.remove_assignment(world.api, PLUG)
    assert not r["ok"] and "Put back" in r["error"]


async def test_finishing_that_fails_doesnt_start_again_every_poll(world, monkeypatch):
    async def boom(*a, **kw):
        raise RuntimeError("storage full")
    monkeypatch.setattr(world.coord.store, "record_ip_change", boom)
    await world.mover.start(PLUG)
    await world.hass.async_block_till_done()
    world.appears(PLUG, "192.168.2.101")
    await world.poll()
    assert world.mover.moves[PLUG]["status"] == "failed"
    await world.poll()
    assert world.mover.moves[PLUG]["status"] == "failed"


# ── the second review ──────────────────────────────────────────────────────────


async def test_read_back_never_fixes_a_mask_to_a_guess(world, cams):
    cams["192.168.1.191"] = Camera("192.168.1.191", prefix=22)
    cams["192.168.1.191"].dvrip_broken = True                  # so the move goes over ONVIF
    await world.mover.start(XMEYE_CAM, "admin", "pw")
    await world.hass.async_block_till_done()
    assert world.mover.moves[XMEYE_CAM]["method"] == "static_onvif"
    cams["192.168.1.191"].dvrip_broken = False
    world.coord.networks = []                                  # e.g. not read after a restart
    log = list(cams["192.168.1.191"].log)
    world.appears(XMEYE_CAM, "192.168.2.78")
    await world.poll()
    assert cams["192.168.1.191"].log == log                    # nothing written to the camera
    assert world.mover.moves[XMEYE_CAM]["status"] == "done"


async def test_a_poll_while_a_move_is_being_saved_doesnt_call_it_interrupted(world, monkeypatch):
    real = dm.Mover._save
    polled = []

    async def save_with_a_poll(self):
        if not polled:
            polled.append(1)
            await self.on_poll(self.coordinator.data)
        await real(self)
    monkeypatch.setattr(dm.Mover, "_save", save_with_a_poll)
    await world.mover.start(PLUG)
    await world.hass.async_block_till_done()
    assert polled and world.mover.moves[PLUG]["status"] == "waiting"


async def test_the_move_goes_to_the_approved_address_or_not_at_all(world):
    r = await world.mover.start(PLUG, target_ip="192.168.2.150")
    assert not r["ok"] and "192.168.2.101" in r["error"] and world.api.calls == []
    r = await world.mover.start(PLUG, target_ip="192.168.2.101")
    assert r["ok"]


async def test_dvrip_stays_off_for_a_login_it_refused_even_after_typing_it_again(world, cams):
    await world.logins.save(XMEYE_CAM, "admin", "pw")
    await world.logins.mark_dvrip_refused(XMEYE_CAM)
    await world.logins.forget(XMEYE_CAM)
    await world.logins.save(XMEYE_CAM, "admin", "pw")
    assert world.logins.dvrip_refused(XMEYE_CAM)
    await world.logins.save(XMEYE_CAM, "admin", "other")
    assert not world.logins.dvrip_refused(XMEYE_CAM)


async def test_a_move_cut_short_after_it_got_there_is_finished(world):
    world.mover.moves[PLUG] = {"mac": PLUG, "name": "Tuya plug", "status": "moving", "old_ip": "192.168.3.40",
                               "new_ip": "192.168.2.101", "can_put_back": True, "category": "iot"}
    world.appears(PLUG, "192.168.2.101")
    await world.poll()
    assert world.mover.moves[PLUG]["status"] == "done" and "192.168.2.101" in world.notes[-1][2]


def test_a_failed_move_that_changed_nothing_holds_no_address(world):
    world.mover.moves["aa:bb:cc:00:00:09"] = {"status": "failed", "new_ip": "192.168.2.101", "can_put_back": False}
    world.mover.moves["aa:bb:cc:00:00:08"] = {"status": "failed", "new_ip": "192.168.2.102", "can_put_back": True}
    taken = world.mover._taken()
    assert "192.168.2.101" not in taken and "192.168.2.102" in taken


async def test_a_login_refused_part_way_through_is_forgotten(world, cams, monkeypatch):
    # A user-level ONVIF account: it may read the settings, not change them.
    cams["192.168.1.54"] = Camera("192.168.1.54")

    class RefusesTheChange(cn.OnvifNet):
        async def set_network(self, *a, **kw):
            raise cn.LoginRefused("NotAuthorized")
    monkeypatch.setattr(cn, "OnvifNet", RefusesTheChange)
    await world.mover.start(AXIS, "admin", "pw")
    await world.hass.async_block_till_done()
    rec = world.mover.moves[AXIS]
    assert rec["status"] == "failed" and not world.logins.has(AXIS)
    assert world.mover.public_moves()[AXIS]["needs_login"] is True


def test_a_suspicion_score_alone_makes_no_candidate():
    # A Mac and an Apple Watch: private MAC addresses, score 6.
    devs = [{"mac": "a", "ip": "192.168.3.44", "category": "unknown", "containment": None, "threat_level": "high",
             "suspicion_score": 6},
            {"mac": "b", "ip": "192.168.3.50", "category": "unknown", "containment": None, "threat_level": "high",
             "suspicion_score": 6, "is_camera": True}]
    found = dm.find_candidates(devs, lambda ip: ip.startswith("192.168.2."))
    assert [c["mac"] for c in found] == ["b"]
    assert found[0]["reasons"] == ["Camera that can reach the internet", "High suspicion score (6)"]
