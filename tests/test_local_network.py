"""Free addresses in the local-only range, keeping devices that are already there, the controller winning over
stored assignments, and creating the range rule."""
from __future__ import annotations

from custom_components.unifi_utopia.local_network import LocalNetworkManager, taken_ips

# A real network, cut down: WLED reservations at .110-.124 overlap Utopia's iot range (.101-.120),
# cameras at .70-.87, the NAS at .245 as the range rule's exception.
USERS = [
    {"_id": "u-wled110", "mac": "aa:00:00:00:01:10", "use_fixedip": True, "fixed_ip": "192.168.2.110"},
    {"_id": "u-wled111", "mac": "aa:00:00:00:01:11", "use_fixedip": True, "fixed_ip": "192.168.2.111"},
    {"_id": "u-cam80", "mac": "00:11:22:00:00:d8", "use_fixedip": True, "fixed_ip": "192.168.2.80"},
    {"_id": "u-cam85", "mac": "00:11:22:00:00:d6", "use_fixedip": True, "fixed_ip": "192.168.2.85"},
    {"_id": "u-rc", "mac": "00:11:22:00:00:a0", "use_fixedip": True, "fixed_ip": "192.168.2.73"},
    {"_id": "u-old", "mac": "aa:00:00:00:09:99", "use_fixedip": False, "fixed_ip": "192.168.2.101"},
]
CLIENTS = [
    {"mac": "aa:00:00:00:01:10", "ip": "192.168.2.110"},
    {"mac": "aa:00:00:00:02:30", "ip": "192.168.2.30"},      # live in the range, no reservation
    {"mac": "00:11:22:00:00:d8", "ip": "192.168.2.80"},
]
EXCEPTIONS = [{"name": "Allow UNAS-2", "address": "192.168.2.245", "rule_index": 20000}]


def manager(hass) -> LocalNetworkManager:
    return LocalNetworkManager(hass)


def test_taken_counts_reservations_live_clients_and_exceptions():
    taken = taken_ips(USERS, CLIENTS, EXCEPTIONS + [{"address": "192.168.2.240/29"},
                                                    {"address": "192.168.2.20-192.168.2.22"}])
    assert {"192.168.2.110", "192.168.2.111", "192.168.2.80", "192.168.2.30", "192.168.2.245"} <= taken
    assert {"192.168.2.241", "192.168.2.246", "192.168.2.20", "192.168.2.22"} <= taken
    assert "192.168.2.101" not in taken          # use_fixedip off: not a reservation
    assert "192.168.2.240/29" not in taken
    # An offline device comes back on the address it last had.
    assert "192.168.2.66" in taken_ips([{"mac": "x", "use_fixedip": False, "last_ip": "192.168.2.66"}], [])


def test_next_free_address_skips_what_the_controller_has_handed_out(hass):
    ln = manager(hass)
    taken = taken_ips(USERS, CLIENTS, EXCEPTIONS)
    assert ln.next_available_ip("camera", taken) == "192.168.2.31"        # .30 is live
    # The iot range (.101-.120) overlaps the WLEDs: .110 and .111 aren't offered.
    ips = []
    for _ in range(12):
        ip = ln.next_available_ip("iot", taken | set(ips))
        ips.append(ip)
    assert "192.168.2.110" not in ips and "192.168.2.111" not in ips
    assert ips[:9] == [f"192.168.2.{o}" for o in range(101, 110)] and ips[9] == "192.168.2.112"
    # Without what the controller says, 0.4.3 would have offered a WLED's address.
    assert "192.168.2.110" in [ln.next_available_ip("iot", {f"192.168.2.{o}" for o in range(101, 110)})]


def test_the_exception_address_is_never_offered(hass):
    ln = manager(hass)
    ln._config["ranges"] = {"nas": [245, 246]}
    assert ln.next_available_ip("nas", taken_ips([], [], EXCEPTIONS)) == "192.168.2.246"


def test_range_info_counts_real_use(hass):
    ln = manager(hass)
    iot = next(r for r in ln.get_range_info(taken_ips(USERS, CLIENTS, EXCEPTIONS)) if r["category"] == "iot")
    assert iot["used"] == 2


class Api:
    def __init__(self, users=None, rules=None):
        self.users = users or USERS
        self.rules = list(rules or [])
        self.fixed: list = []
        self.created: list = []
        self.traffic_rules: list = []

    async def get_user_by_mac(self, mac):
        return next((dict(u, last_ip=u.get("fixed_ip")) for u in self.users if u["mac"] == mac), None)

    async def set_fixed_ip(self, user_id, ip):
        self.fixed.append((user_id, ip))

    async def get_traffic_rules(self):
        return self.traffic_rules

    async def create_traffic_rule(self, rule):
        self.traffic_rules.append(dict(rule, _id=f"t{len(self.traffic_rules)}"))
        return self.traffic_rules[-1]

    async def get_firewall_rules(self):
        return self.rules

    async def create_firewall_rule(self, rule):
        if rule["action"] == "drop" and getattr(self, "refuse_drop", False):
            raise RuntimeError("400: api.err.FirewallRuleIndexOutOfRange")
        self.created.append(dict(rule, _id=f"f{len(self.created)}"))
        return self.created[-1]


async def test_assigning_a_device_already_in_the_range_keeps_its_address(hass):
    ln = manager(hass)
    api = Api()
    r = await ln.assign_local_ip(api, "00:11:22:00:00:A0", "camera", "Driveway", taken=taken_ips(USERS, CLIENTS))
    assert r["ok"] and r["ip"] == "192.168.2.73" and r["already_local"]
    assert api.fixed == [] and api.traffic_rules == []                 # nothing changed on the controller
    assert ln.assignments["00:11:22:00:00:a0"]["ip"] == "192.168.2.73"


async def test_assigning_from_outside_takes_a_free_address(hass):
    ln = manager(hass)
    api = Api(users=[{"_id": "u1", "mac": "aa:00:00:00:00:01", "use_fixedip": False, "fixed_ip": ""}])
    api.users[0]["ip"] = "192.168.3.40"
    r = await ln.assign_local_ip(api, "aa:00:00:00:00:01", "camera", taken=taken_ips(USERS, CLIENTS))
    assert r["ok"] and r["ip"] == "192.168.2.31" and api.fixed == [("u1", "192.168.2.31")]


async def test_the_controller_wins_over_stored_assignments(hass):
    ln = manager(hass)
    # What Utopia held on Dec 16.
    ln._assignments = {
        "00:11:22:00:00:d8": {"ip": "192.168.2.30", "name": ""},
        "00:11:22:00:00:d6": {"ip": "192.168.2.31", "name": ""},
        "00:11:22:00:00:a0": {"ip": "192.168.2.32", "name": "Driveway"},
        "aa:00:00:00:02:30": {"ip": "192.168.2.30", "name": "in step"},
    }
    users = USERS + [{"_id": "x", "mac": "aa:00:00:00:02:30", "use_fixedip": False}]
    changes = await ln.sync_with_controller(users, CLIENTS, "2026-12-16T13:00:00")
    assert {c["mac"]: (c["utopia_ip"], c["controller_ip"]) for c in changes} == {
        "00:11:22:00:00:d8": ("192.168.2.30", "192.168.2.80"),
        "00:11:22:00:00:d6": ("192.168.2.31", "192.168.2.85"),
        "00:11:22:00:00:a0": ("192.168.2.32", "192.168.2.73"),
    }
    assert ln.assignments["00:11:22:00:00:a0"]["ip"] == "192.168.2.73"
    assert ln.drift[0]["at"] == "2026-12-16T13:00:00"
    assert await ln.sync_with_controller(users, CLIENTS) == []                  # in step now


async def test_status_counts_devices_the_range_rule_cuts_off(hass):
    ln = manager(hass)
    ln._assignments = {"00:11:22:00:00:d8": {"ip": "192.168.2.80"}, "aa:00:00:00:00:01": {"ip": "192.168.3.5"}}
    api = Api()
    api.traffic_rules = [{"description": "UB: 00:11:22:00:00:30 local-only"}]
    rule = {"name": "Block 192.168.2.x from internet (local-only)"}
    st = await ln.get_firewall_status(api, rule, cut_off=lambda mac, ip: ip.startswith("192.168.2."))
    assert (st["api"], st["exists"], st["blocked_count"], st["total_devices"], st["per_device_rules"]) == (
        "range_rule", True, 1, 2, 1)
    st = await ln.get_firewall_status(api)
    assert st["api"] == "v2_per_device" and st["blocked_count"] == 0


async def test_creating_the_range_rule(hass):
    ln = manager(hass)
    api = Api()
    r = await ln.create_range_rule(api, [{"ip": "192.168.2.245", "name": "UNAS-2"}])
    assert r["ok"] and [(x["action"], x["src_address"], x["rule_index"]) for x in api.created] == [
        ("accept", "192.168.2.245", 20000), ("drop", "192.168.2.0/24", 20001)]
    # Again: the controller has it now.
    api.rules = api.created
    r = await ln.create_range_rule(api, [])
    assert not r["ok"] and "already" in r["error"]


async def test_range_rule_exceptions_must_be_in_the_range_and_a_failure_leaves_nothing_cut_off(hass):
    ln = manager(hass)
    api = Api()
    r = await ln.create_range_rule(api, [{"ip": "192.168.1.101", "name": "Blue Iris"}])
    assert not r["ok"] and api.created == []
    api.refuse_drop = True
    r = await ln.create_range_rule(api, [{"ip": "192.168.2.245", "name": "UNAS-2"}])
    assert not r["ok"] and [x["action"] for x in api.created] == ["accept"]
