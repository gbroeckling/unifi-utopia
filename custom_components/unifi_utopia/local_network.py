"""Local-only network manager.

Manages the 192.168.2.x subnet for devices that should work locally
but have no internet access.  Handles:
  - IP range assignment by device category
  - Auto-picking the next available IP
  - DHCP reservation creation via UniFi API
  - Firewall rule management (block 192.168.2.0/24 from WAN)
  - Persistent tracking of assignments
"""
from __future__ import annotations

import logging
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

_LOGGER = logging.getLogger(__name__)


def _has_rule_for(descriptions: list[str], mac: str) -> bool:
    """True if one of our "UB: <mac> local-only" rules exists for this MAC."""
    prefix = f"ub: {mac.lower()}"
    return any(d.startswith(prefix) for d in descriptions)


def taken_ips(users: list[dict[str, Any]] | None, clients: list[dict[str, Any]] | None,
              exceptions: list[dict[str, Any]] | None = None) -> set[str]:
    """Addresses nobody else may be given: every DHCP reservation on the
    controller, every address a live client is on, and each single address a
    range rule makes an exception for (a NAS that needs the internet)."""
    out = {u.get("fixed_ip", "") for u in users or [] if u.get("use_fixedip") and u.get("fixed_ip")}
    # The address each known device last had: an offline device with its own
    # static IP comes back on it.
    out |= {u.get("last_ip", "") for u in users or [] if u.get("last_ip")}
    out |= {c.get("ip", "") for c in clients or [] if c.get("ip")}
    for e in exceptions or []:
        for a in str(e.get("address", "")).split(","):
            out |= _addresses(a.strip())
    return {ip for ip in out if ip}


def _addresses(value: str, limit: int = 1024) -> set[str]:
    """'192.168.2.5', '192.168.2.240/29' or '192.168.2.10-192.168.2.20' as a
    set of addresses (nothing for anything bigger than *limit*)."""
    import ipaddress
    try:
        if "-" in value:
            a, _, b = value.partition("-")
            lo, hi = int(ipaddress.IPv4Address(a.strip())), int(ipaddress.IPv4Address(b.strip()))
            return {str(ipaddress.IPv4Address(n)) for n in range(lo, hi + 1)} if 0 <= hi - lo < limit else set()
        net = ipaddress.IPv4Network(value, strict=False)
    except ValueError:
        return set()
    if net.num_addresses == 1:
        return {str(net.network_address)}
    return {str(h) for h in net.hosts()} if net.num_addresses <= limit else set()


STORAGE_KEY = "unifi_utopia_localnet"
STORAGE_VERSION = 1

# ── Subnet configuration ─────────────────────────────────────────────

LOCAL_SUBNET = "192.168.2"
LOCAL_CIDR = "192.168.2.0/24"

# Firewall rule name managed by UniFi Utopia.
FIREWALL_RULE_NAME = "UniFi Utopia - Block Local-Only from WAN"

# ── IP range assignments by category ─────────────────────────────────
# Each tuple is (start, end) inclusive.

CATEGORY_RANGES: dict[str, tuple[int, int]] = {
    "camera":        (30, 50),
    "esphome":       (51, 70),
    "led":           (71, 90),
    "smart_speaker": (91, 100),
    "iot":           (101, 120),
    "streaming":     (121, 130),
    "printer":       (131, 140),
    "gaming":        (141, 150),
    "crypto":        (151, 160),
    "nas":           (161, 170),
    "ha_device":     (171, 180),
    "networking":    (181, 190),
    "computer":      (191, 210),
    "phone":         (211, 220),
    "tablet":        (221, 230),
}

# Catch-all for categories not listed above.
DEFAULT_RANGE = (231, 250)

# Reserved — never auto-assign.
RESERVED = {1, 2, 3, 4, 5, 255}


class LocalNetworkManager:
    """Manage 192.168.2.x assignments and the WAN-block firewall rule."""

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass
        self._store = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self._assignments: dict[str, dict[str, Any]] = {}
        self._firewall_rule_id: str | None = None
        self._config: dict[str, Any] = {}
        # mac → the last move into the range (see device_move.py), kept for Put back.
        self._moves: dict[str, dict[str, Any]] = {}
        # Assignments the controller disagreed with, newest first (the controller won).
        self._drift: list[dict[str, Any]] = []

    # ── Persistence ──────────────────────────────────────────────────

    async def async_load(self) -> None:
        data = await self._store.async_load()
        if data and isinstance(data, dict):
            self._assignments = data.get("assignments", {})
            self._firewall_rule_id = data.get("firewall_rule_id")
            # Load user-customized config (subnet, ranges) if present.
            self._config = data.get("config", {})
            self._moves = data.get("moves", {})
            self._drift = data.get("drift", [])
        _LOGGER.debug("Local-net: loaded %d assignments", len(self._assignments))

    async def async_save(self) -> None:
        await self._store.async_save({
            "assignments": self._assignments,
            "firewall_rule_id": self._firewall_rule_id,
            "config": self._config,
            "moves": self._moves,
            "drift": self._drift,
        })

    # ── Config (user-customizable, defaults to constants above) ──────

    @property
    def subnet(self) -> str:
        return self._config.get("subnet", LOCAL_SUBNET)

    @property
    def cidr(self) -> str:
        return self._config.get("cidr", LOCAL_CIDR)

    @property
    def category_ranges(self) -> dict[str, tuple[int, int]]:
        custom = self._config.get("ranges")
        if custom:
            return {k: tuple(v) for k, v in custom.items()}
        return CATEGORY_RANGES

    async def update_config(
        self, subnet: str | None = None, cidr: str | None = None,
        ranges: dict | None = None
    ) -> None:
        """Update user-configurable network settings."""
        if subnet is not None:
            self._config["subnet"] = subnet
        if cidr is not None:
            self._config["cidr"] = cidr
        if ranges is not None:
            self._config["ranges"] = ranges
        await self.async_save()

    # ── Queries ──────────────────────────────────────────────────────

    @property
    def assignments(self) -> dict[str, dict[str, Any]]:
        return self._assignments

    @property
    def firewall_rule_id(self) -> str | None:
        return self._firewall_rule_id

    def get_assignment(self, mac: str) -> dict[str, Any] | None:
        return self._assignments.get(mac.lower())

    @property
    def moves(self) -> dict[str, dict[str, Any]]:
        return self._moves

    @property
    def drift(self) -> list[dict[str, Any]]:
        return self._drift

    def in_range(self, ip: str) -> bool:
        """True if *ip* is in the local-only subnet."""
        return bool(ip) and ip.startswith(self.subnet + ".")

    def used_ips(self, taken: set[str] | None = None) -> set[int]:
        """Last octets in use: Utopia's own assignments plus *taken*, the
        addresses the controller has handed out (see taken_ips)."""
        ips = set()
        for ip in [info.get("ip", "") for info in self._assignments.values()] + list(taken or ()):
            if self.in_range(ip):
                try:
                    ips.add(int(ip.split(".")[-1]))
                except ValueError:
                    pass
        return ips

    def next_available_ip(self, category: str, taken: set[str] | None = None) -> str | None:
        """Pick the next free IP in the category's range.

        Waterfall strategy — never returns None until ALL 254 addresses
        are exhausted:
          1. Try the category's own range first
          2. Try the overflow/default range
          3. Steal from other category ranges that have free slots
             (least-used ranges first)
          4. Sweep the entire .1-.254 space for anything still free
        """
        used = self.used_ips(taken) | RESERVED
        cat_ranges = self.category_ranges
        own_start, own_end = cat_ranges.get(category, DEFAULT_RANGE)

        # 1. Own category range.
        for octet in range(own_start, own_end + 1):
            if octet not in used:
                return f"{self.subnet}.{octet}"

        # 2. Default / overflow range.
        if (own_start, own_end) != DEFAULT_RANGE:
            ds, de = DEFAULT_RANGE
            for octet in range(ds, de + 1):
                if octet not in used:
                    return f"{self.subnet}.{octet}"

        # 3. Steal from other ranges, least-used first.
        other_ranges = [
            (cat, s, e) for cat, (s, e) in cat_ranges.items()
            if (s, e) != (own_start, own_end)
        ]
        # Sort by how many free slots each range has (most free first).
        other_ranges.sort(
            key=lambda r: -sum(1 for o in range(r[1], r[2] + 1) if o not in used)
        )
        for _cat, s, e in other_ranges:
            for octet in range(s, e + 1):
                if octet not in used:
                    _LOGGER.info(
                        "Category %s full, borrowing .%d from %s range",
                        category, octet, _cat,
                    )
                    return f"{self.subnet}.{octet}"

        # 4. Full sweep — anything from .1 to .254 that's still free.
        for octet in range(1, 255):
            if octet not in used:
                _LOGGER.info(
                    "All ranges full, using last-resort .%d for %s",
                    octet, category,
                )
                return f"{self.subnet}.{octet}"

        _LOGGER.error("All 254 addresses in %s.x are exhausted", self.subnet)
        return None

    def get_range_info(self, taken: set[str] | None = None) -> list[dict[str, Any]]:
        """Return IP range info for dashboard display."""
        used = self.used_ips(taken)
        ranges = []
        for cat, (start, end) in sorted(self.category_ranges.items(), key=lambda x: x[1][0]):
            total = end - start + 1
            used_in_range = len([o for o in range(start, end + 1) if o in used])
            ranges.append({
                "category": cat,
                "range": f"{self.subnet}.{start}-{end}",
                "total": total,
                "used": used_in_range,
                "available": total - used_in_range,
            })
        return ranges

    # ── Actions ──────────────────────────────────────────────────────

    async def assign_local_ip(
        self,
        api: Any,
        mac: str,
        category: str,
        name: str = "",
        store: Any = None,
        taken: set[str] | None = None,
    ) -> dict[str, Any]:
        """Assign a local-only IP to a device by DHCP reservation.

        1. Check for existing reservation and record the change
        2. Pick next available IP in the category range, skipping *taken*
           (see taken_ips). A device already in the range keeps its address:
           recorders like Blue Iris point at it.
        3. Set a DHCP reservation via the API
        4. Block internet via traffic rule
        5. Store the assignment locally
        """
        mac = mac.lower()

        # Check if already assigned to local-only.
        existing = self._assignments.get(mac)
        if existing:
            return {"ok": True, "ip": existing["ip"], "already_assigned": True}

        # Find the UniFi user record.
        user = await api.get_user_by_mac(mac)
        if not user:
            return {"ok": False, "error": f"MAC {mac} not found on controller"}

        user_id = user.get("_id", "")
        if not user_id:
            return {"ok": False, "error": "User record has no ID"}

        here = user.get("last_ip", "") or user.get("ip", "")
        if self.in_range(here):
            # Never move a device that's already in the range: only record it.
            self._assignments[mac] = {"ip": here, "category": category, "name": name, "user_id": user_id,
                                      "traffic_rule_id": "", "previous_ip": "",
                                      "had_reservation": bool(user.get("use_fixedip")), "kept": True}
            await self.async_save()
            return {"ok": True, "ip": here, "mac": mac, "category": category, "already_local": True}

        ip = self.next_available_ip(category, taken)
        if not ip:
            return {"ok": False, "error": "No available IPs in range"}

        # Check for existing reservation and record the change.
        old_ip = ""
        had_reservation = user.get("use_fixedip", False)
        if had_reservation:
            old_ip = user.get("fixed_ip", "")
            _LOGGER.info(
                "Device %s already has reservation at %s, moving to %s",
                mac, old_ip, ip,
            )

        # Record IP change in the device store.
        if store and old_ip:
            await store.record_ip_change(mac, old_ip, ip, "local_only_assignment")
        elif store:
            # Record current DHCP IP before the change.
            current_ip = user.get("last_ip", "") or user.get("ip", "")
            if current_ip:
                await store.record_ip_change(mac, current_ip, ip, "local_only_assignment")

        # Set the DHCP reservation (overwrites any existing one).
        try:
            await api.set_fixed_ip(user_id, ip)
        except Exception as err:
            return {"ok": False, "error": f"Failed to set reservation: {err}"}

        # Block internet for this device via v2 Traffic Rule.
        block_result = await self.block_device_internet(api, mac)
        rule_id = block_result.get("rule_id", "")

        # Store locally.
        self._assignments[mac] = {
            "ip": ip,
            "category": category,
            "name": name,
            "user_id": user_id,
            "traffic_rule_id": rule_id,
            "previous_ip": old_ip,
            "had_reservation": had_reservation,
        }
        await self.async_save()

        _LOGGER.info("Assigned %s → %s (was: %s, category: %s, internet blocked: %s)",
                      mac, ip, old_ip or "dhcp", category, block_result.get("ok", False))
        return {"ok": True, "ip": ip, "mac": mac, "category": category,
                "previous_ip": old_ip,
                "had_reservation": had_reservation,
                "internet_blocked": block_result.get("ok", False),
                "block_error": block_result.get("error", "")}

    async def remove_assignment(self, api: Any, mac: str) -> dict[str, Any]:
        """Forget Utopia's local-only record of a device. Its reservation and
        rules on the controller stay as they are (since 0.4.4: clearing them
        could drop a device out of the range at its next renewal, or take away
        a rule Utopia didn't make). A device Utopia moved goes back with Put
        back instead."""
        mac = mac.lower()
        if not self._assignments.get(mac):
            return {"ok": False, "error": "Not assigned"}
        if (self._moves.get(mac) or {}).get("can_put_back"):
            return {"ok": False, "error": "Utopia moved this device: use Put back on the Local Only page."}
        self._assignments.pop(mac, None)
        await self.async_save()
        return {"ok": True, "mac": mac}

    # ── Firewall rule ────────────────────────────────────────────────
    #
    # Tries v2 Traffic Rules API first (newer UCG Max firmware), then
    # falls back to legacy firewall rules API. Only ever creates a
    # rule that blocks 192.168.2.0/24 from reaching the internet.

    async def ensure_firewall_rule(self, api: Any, cut_off: Any = None) -> dict[str, Any]:
        """Verify internet blocking is active for local-only devices.

        On the UCG Max, internet blocking is done per-device using v2
        Traffic Rules (one rule per MAC). This method checks that all
        assigned devices have their block rule in place.
        """
        if not self._assignments:
            return {"ok": True, "status": "no_devices_assigned",
                    "message": "No devices assigned to local-only yet. Assign a device first."}

        # Check existing traffic rules for our blocks.
        blocked = 0
        missing = []
        try:
            rules = await api.get_traffic_rules()
            rule_descs = [r.get("description", "").lower() for r in rules]
            for mac, info in self._assignments.items():
                if _has_rule_for(rule_descs, mac) or (cut_off and cut_off(mac, info.get("ip", ""))):
                    blocked += 1
                else:
                    missing.append(mac)
        except Exception as err:
            return {"ok": False, "error": f"Could not check rules: {err}"}

        # Create missing rules.
        created = 0
        for mac in missing:
            result = await self.block_device_internet(api, mac)
            if result.get("ok"):
                created += 1

        total = len(self._assignments)
        return {
            "ok": True,
            "status": "per_device",
            "total_devices": total,
            "already_blocked": blocked,
            "newly_blocked": created,
            "message": f"{blocked + created}/{total} devices have internet blocked",
        }

    async def _try_create_traffic_rule(self, api: Any) -> dict[str, Any]:
        """Try creating a v2 Traffic Rule (newer UCG Max firmware)."""
        # v2 Traffic Rules require ALL fields present, UPPERCASE action,
        # and proper schedule/bandwidth objects.
        # The UCG Max v2 API only supports per-client or per-network
        # rules, not per-subnet. So instead of one subnet rule, we
        # block internet for each device individually when it gets
        # assigned to local-only. This method creates a single rule
        # that blocks a specific MAC from internet.
        return {"ok": False, "error": "Subnet rules not supported — using per-device blocking instead"}

    async def block_device_internet(self, api: Any, mac: str) -> dict[str, Any]:
        """Block a specific device from internet using v2 Traffic Rules.

        Uses the exact payload format from aiounifi's test fixtures
        (the official HA UniFi library) — proven to work on real controllers.
        """
        # Step 1: Read existing traffic rules to learn what works.
        try:
            existing = await api.get_traffic_rules()
            _LOGGER.debug("Found %d existing traffic rules", len(existing))
        except Exception as err:
            _LOGGER.warning("Could not read traffic rules: %s", err)
            existing = []

        # Don't stack up duplicates if this device already has its rule.
        for rule in existing:
            if _has_rule_for([rule.get("description", "").lower()], mac):
                return {"ok": True, "rule_id": rule.get("_id", ""), "mac": mac, "existing": True}

        # Step 2: If we have existing rules, clone one as a template
        # and modify it. This guarantees the format matches what the
        # controller expects. If no existing rules, use the aiounifi
        # fixture format.
        template = None
        for rule in existing:
            if rule.get("action") == "BLOCK" and rule.get("matching_target") == "INTERNET":
                template = rule
                break

        if template:
            # Clone the template, change the target device and description.
            import copy
            payload = copy.deepcopy(template)
            payload.pop("_id", None)
            payload["description"] = f"UB: {mac.lower()} local-only"
            payload["enabled"] = True
            payload["target_devices"] = [
                {"client_mac": mac.lower(), "type": "CLIENT"}
            ]
        else:
            # No template — use the exact aiounifi fixture format.
            payload = {
                "action": "BLOCK",
                "app_category_ids": [],
                "app_ids": [],
                "bandwidth_limit": {
                    "download_limit_kbps": 1024,
                    "enabled": False,
                    "upload_limit_kbps": 1024,
                },
                "description": f"UB: {mac.lower()} local-only",
                "domains": [],
                "enabled": True,
                "ip_addresses": [],
                "ip_ranges": [],
                "matching_target": "INTERNET",
                "network_ids": [],
                "regions": [],
                "schedule": {
                    "date_end": "",
                    "date_start": "",
                    "mode": "ALWAYS",
                    "repeat_on_days": [],
                    "time_all_day": False,
                    "time_range_end": "12:00",
                    "time_range_start": "09:00",
                },
                "target_devices": [
                    {"client_mac": mac.lower(), "type": "CLIENT"}
                ],
            }

        # Step 3: Create the rule.
        try:
            result = await api.create_traffic_rule(payload)
            rule_id = ""
            if isinstance(result, dict):
                rule_id = result.get("_id", "")
            _LOGGER.info("Blocked internet for %s (rule: %s)", mac, rule_id)
            return {"ok": True, "rule_id": rule_id, "mac": mac}
        except Exception as err:
            _LOGGER.error("Failed to block %s: %s", mac, err)
            return {"ok": False, "error": str(err)}

    async def unblock_device_internet(self, api: Any, mac: str) -> dict[str, Any]:
        """Remove the internet block for a specific device."""
        try:
            rules = await api.get_traffic_rules()
            for rule in rules:
                desc = rule.get("description", "")
                if f"UB: {mac.lower()}" in desc.lower() or f"ub: {mac.lower()}" in desc.lower():
                    await api.delete_traffic_rule(rule["_id"])
                    _LOGGER.info("Unblocked internet for %s", mac)
                    return {"ok": True, "mac": mac}
            return {"ok": False, "error": "No matching rule found"}
        except Exception as err:
            return {"ok": False, "error": str(err)}

    async def _try_create_legacy_rule(self, api: Any) -> dict[str, Any]:
        """Legacy firewall rules — not supported on newer UCG Max."""
        return {"ok": False, "error": "Legacy API not supported on this controller"}

    async def get_firewall_status(self, api: Any, range_rule: dict[str, Any] | None = None,
                                  cut_off: Any = None) -> dict[str, Any]:
        """Internet blocking for local-only devices: the controller's range
        rule when it has one (see firewall_rules.rule_for_range), with
        per-device "UB:" rules as the fallback. *cut_off(mac, ip)* says
        whether the controller's own rules already cut a device off."""
        blocked_count = 0
        total = len(self._assignments)
        per_device = 0
        try:
            rules = await api.get_traffic_rules()
            rule_descs = [r.get("description", "").lower() for r in rules]
            per_device = sum(1 for d in rule_descs if d.startswith("ub: ") and d.endswith("local-only"))
            for mac, info in self._assignments.items():
                if _has_rule_for(rule_descs, mac) or (cut_off and cut_off(mac, info.get("ip", ""))):
                    blocked_count += 1
        except Exception:
            pass

        if range_rule:
            return {
                "exists": True,
                "enabled": blocked_count == total,
                "blocked_count": blocked_count,
                "total_devices": total,
                "per_device_rules": per_device,
                "name": range_rule.get("name", ""),
                "api": "range_rule",
            }
        if not self._assignments:
            return {"exists": False, "message": "No devices assigned yet", "per_device_rules": per_device}
        return {
            "exists": blocked_count > 0,
            "enabled": blocked_count == total,
            "blocked_count": blocked_count,
            "total_devices": total,
            "per_device_rules": per_device,
            "name": f"Per-device internet blocking ({blocked_count}/{total})",
            "api": "v2_per_device",
        }

    async def create_range_rule(self, api: Any, exceptions: list[dict[str, str]]) -> dict[str, Any]:
        """Create the range rule on a legacy-firewall controller: an accept
        for each exception ({ip, name}), then a drop for the local-only
        subnet below them, all from rule_index 20000 up."""
        from .firewall_rules import parse_firewall_rules, range_rule_payloads, rule_for_range
        try:
            existing = await api.get_firewall_rules()
        except Exception as err:
            return {"ok": False, "error": f"Could not read the firewall rules: {err}"}
        if rule_for_range(parse_firewall_rules(existing), self.cidr):
            return {"ok": False, "error": f"The controller already has a rule for {self.cidr}"}
        bad = [e.get("ip", "") for e in exceptions if not self.in_range(e.get("ip", ""))]
        if bad:
            return {"ok": False, "error": f"Not in {self.cidr}: {', '.join(bad)}"}
        made = []
        for rule in range_rule_payloads(existing, self.cidr, exceptions):
            try:
                res = await api.create_firewall_rule(rule)
            except Exception as err:
                # The exceptions go first, so a failure leaves nothing cut off.
                return {"ok": False, "error": str(err), "rules": made}
            made.append({"name": rule["name"], "rule_index": rule["rule_index"],
                         "id": (res or {}).get("_id", "") if isinstance(res, dict) else ""})
        _LOGGER.info("Created the local-only range rule for %s (%d rules)", self.cidr, len(made))
        return {"ok": True, "rules": made}

    async def sync_with_controller(self, users: list[dict[str, Any]], clients: list[dict[str, Any]],
                             now_iso: str = "") -> list[dict[str, Any]]:
        """Keep the stored assignments in line with the controller, which
        wins: an assignment takes the device's reservation, or the address
        it's live on when it has none. Each change is kept (newest first) so
        the panel can show it. Returns this call's changes."""
        by_mac = {str(u.get("mac", "")).lower(): u for u in users or []}
        live = {str(c.get("mac", "")).lower(): c.get("ip", "") for c in clients or []}
        changes = []
        for mac, info in self._assignments.items():
            user = by_mac.get(mac)
            if user is None:
                continue
            reserved = user.get("fixed_ip", "") if user.get("use_fixedip") else ""
            actual = reserved or live.get(mac, "")
            if actual and actual != info.get("ip"):
                changes.append({"mac": mac, "name": info.get("name") or user.get("name") or user.get("hostname") or "",
                                "utopia_ip": info.get("ip", ""), "controller_ip": actual,
                                "reservation": reserved, "at": now_iso})
                info["ip"] = actual
        if changes:
            self._drift = (changes + self._drift)[:20]
            await self.async_save()
        return changes
