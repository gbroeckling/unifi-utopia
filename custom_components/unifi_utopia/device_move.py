"""Problem devices, and moving them into the local-only range once approved.

A device on DHCP gets a reservation in the range, then is reconnected (Wi-Fi)
or restarted (ONVIF) so it asks for its address again. A camera with its own
static IP gets the new address set on the camera itself (XMEye's DVRIP or
ONVIF), stays static, and gets the matching reservation too.

Nothing already in the range is ever moved. Each move keeps what it changed,
so Put back can undo it. Utopia never touches Blue Iris or any other
recorder: the old and new address are on the card, in the notification and
in the unifi_utopia_device_moved event.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ipaddress
import logging
import time
from typing import Any

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

LOGIN_STORE_KEY = "unifi_utopia_camera_logins"
SETTLE_S = 300        # how long a reconnect, restart or address change gets to show on the controller
READBACK_TRIES = 6    # reading a camera's settings back at its new address, 10 s apart
DVRIP_PORT = 34567

# Never offered for a move: these need the internet, or are what everything
# else depends on.
NOT_CANDIDATES = {"computer", "phone", "tablet", "networking", "nas", "ha_device", "crypto",
                  "gaming", "streaming", "smart_speaker"}
PRIORITY_ORDER = {"high": 0, "medium": 1, "low": 2}
ACTIVE = ("moving", "waiting", "putting_back")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def lan_for(networks: list[dict[str, Any]], ip: str, also: str = "") -> tuple[int, str] | None:
    """(prefix length, gateway) of the controller network *ip* is on, e.g.
    (22, "192.168.1.1") for "192.168.1.1/22". With *also*, that address has to
    be on the same network. None when no known network holds them: then
    Utopia doesn't know the mask and gateway to give a camera."""
    try:
        addrs = [ipaddress.IPv4Address(a) for a in (ip, also) if a]
    except ValueError:
        return None
    for n in networks or []:
        try:
            iface = ipaddress.IPv4Interface(n.get("ip_subnet") or "")
        except ValueError:
            continue
        if addrs and all(a in iface.network for a in addrs):
            return iface.network.prefixlen, str(iface.ip)
    return None


def is_xmeye(device: dict[str, Any]) -> bool:
    text = " ".join(str(device.get(k) or "") for k in ("vendor", "onvif_manufacturer", "hostname", "name")).lower()
    onvif = device.get("onvif") or {}
    text += " " + str(onvif.get("manufacturer") or "").lower()
    return any(w in text for w in ("xmeye", "xiongmai", "hangzhou xiongmai", "h264dvr", "netsurveillance"))


class Logins:
    """Camera logins, saved in Home Assistant's storage only (asked once per
    camera, kept for later moves and Put back). Never sent back to the panel
    and never logged."""

    def __init__(self, hass: Any) -> None:
        from homeassistant.helpers.storage import Store
        self._store = Store(hass, 1, LOGIN_STORE_KEY)
        self._logins: dict[str, dict[str, str]] = {}
        # mac → a hash of the login its DVRIP (port 34567) refused: that login
        # is never tried there again, these cameras lock you out after a few.
        self._dvrip_refused: dict[str, str] = {}

    async def async_load(self) -> None:
        data = await self._store.async_load()
        if isinstance(data, dict):
            self._logins = data.get("logins", {})
            refused = data.get("dvrip_refused", {})
            self._dvrip_refused = refused if isinstance(refused, dict) else {}

    async def _write(self) -> None:
        await self._store.async_save({"logins": self._logins, "dvrip_refused": self._dvrip_refused})

    @staticmethod
    def _hash(login: tuple[str, str]) -> str:
        import hashlib
        return hashlib.sha256(f"{login[0]}\0{login[1]}".encode()).hexdigest()

    def dvrip_refused(self, mac: str) -> bool:
        """True if DVRIP refused the login saved for *mac* now."""
        login = self.get(mac)
        return bool(login) and self._dvrip_refused.get(mac.lower()) == self._hash(login)

    async def mark_dvrip_refused(self, mac: str) -> None:
        login = self.get(mac)
        if login:
            self._dvrip_refused[mac.lower()] = self._hash(login)
            await self._write()

    def has(self, mac: str) -> bool:
        return mac.lower() in self._logins

    def get(self, mac: str) -> tuple[str, str] | None:
        found = self._logins.get(mac.lower())
        return (found["username"], found["password"]) if found else None

    async def save(self, mac: str, username: str, password: str) -> None:
        """Keep a login the camera accepted. DVRIP's refusal sticks to the login
        it refused: a different one may get one try there."""
        mac = mac.lower()
        self._logins[mac] = {"username": username, "password": password}
        await self._write()

    async def forget(self, mac: str) -> None:
        if self._logins.pop(mac.lower(), None) is not None:
            await self._write()


def find_candidates(devices: list[dict[str, Any]], in_range: Any,
                    reservations: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Devices worth moving into the range, each with its reasons.

    *devices* are enriched clients (coordinator enrich_client), *in_range(ip)*
    says whether an address is in the local-only range, and *reservations*
    is mac → reserved address on the controller. A device already in the
    range is never a candidate. One already cut off from the internet only is
    when it has a reservation in the range it hasn't moved to."""
    reservations = reservations or {}
    out = []
    for d in devices:
        mac, ip = str(d.get("mac", "")).lower(), d.get("ip") or ""
        if not mac or not ip or in_range(ip) or d.get("state") == "ignored":
            continue
        cat = d.get("category") or "unknown"
        if cat in NOT_CANDIDATES and not d.get("is_camera"):
            continue
        reasons: list[tuple[str, str]] = []
        reserved = reservations.get(mac, "")
        if reserved and in_range(reserved) and reserved != ip:
            reasons.append(("high", f"Has a {reserved} reservation but is still on {ip}"))
        contained = d.get("containment") is not None
        if contained and not reasons:
            continue
        if not contained:
            if d.get("is_camera"):
                reasons.append(("high", "Camera that can reach the internet"))
            ha = d.get("home_automation") or {}
            if ha.get("tier") == "cloud_local":
                reasons.append(("low", f"{ha.get('brand') or 'It'} talks to its cloud. It can run locally: "
                                       "switch Home Assistant to that first, or it stops working"))
        vulns = d.get("vulns") or {}
        exploited = [f["cve"] for f in vulns.get("findings") or [] if f.get("status") in ("affected", "likely")]
        if exploited:
            reasons.append(("high", "Firmware with known exploited flaws (" + ", ".join(exploited[:3]) + ")"))
        if (vulns.get("firmware_age_years") or 0) >= 5:
            reasons.append(("medium", f"Firmware is {vulns['firmware_age_years']} years old"))
        ph = d.get("phone_home") or {}
        if ph.get("clouds"):
            reasons.append(("medium", "Tries to reach " + ", ".join(sorted(ph["clouds"])[:3])))
        if ph.get("port_sweep"):
            reasons.append(("medium", "Tries many ports on one server, looking for a way out"))
        if ph.get("dns_bypass"):
            reasons.append(("low", "Uses its own DNS server"))
        if not reasons:
            # A suspicion score alone isn't a reason to move anything: phones and
            # laptops with private MAC addresses score high.
            continue
        if d.get("threat_level") == "high" and (d.get("is_camera") or cat in ("iot", "unknown")):
            reasons.append(("medium", f"High suspicion score ({d.get('suspicion_score', 0)})"))
        priority = min((p for p, _ in reasons), key=lambda p: PRIORITY_ORDER[p])
        out.append({
            "mac": mac, "name": d.get("name") or d.get("hostname") or "", "ip": ip,
            "vendor": d.get("vendor", ""), "category": cat, "category_label": d.get("category_label", ""),
            "category_icon": d.get("category_icon", ""), "is_camera": bool(d.get("is_camera")),
            "wired": bool(d.get("wired")), "reasons": [r for _, r in reasons], "priority": priority,
            "reserved": reserved,
        })
    out.sort(key=lambda c: (PRIORITY_ORDER[c["priority"]], c["name"].lower(), c["ip"]))
    return out


class Mover:
    """Moves devices into the local-only range and puts them back."""

    def __init__(self, hass: Any, api: Any, local_net: Any, coordinator: Any, logins: Logins,
                 onvif: Any = None, scanner: Any = None, session: Any = None) -> None:
        self.hass = hass
        self.api = api
        self.local_net = local_net
        self.coordinator = coordinator
        self.logins = logins
        self.onvif = onvif
        self.scanner = scanner
        self._session = session
        self._tasks: dict[str, asyncio.Task] = {}
        self._lock = asyncio.Lock()      # one approval at a time, so two never pick the same address

    # ── what the panel reads ─────────────────────────────────────────

    @property
    def moves(self) -> dict[str, dict[str, Any]]:
        return self.local_net.moves

    def public_moves(self) -> dict[str, dict[str, Any]]:
        """Moves without what Put back keeps for itself, and whether Put back
        needs the camera's login (a static camera whose login isn't saved)."""
        return {m: {**{k: v for k, v in rec.items() if k not in ("before", "made_rule", "deadline", "channel",
                                                                  "user_id", "escalated")},
                    "needs_login": bool(rec.get("static") and not self.logins.has(m))}
                for m, rec in self.moves.items()}

    def _reservations(self) -> dict[str, str]:
        return {str(u.get("mac", "")).lower(): u.get("fixed_ip", "")
                for u in self.coordinator.users if u.get("use_fixedip") and u.get("fixed_ip")}

    def _taken(self, exclude: str = "") -> set[str]:
        """Addresses nobody may be moved to: what the controller has handed
        out (local_network.taken_ips), plus where every move that isn't put
        back is going, since the controller's reservations are read only every
        few minutes. *exclude*: leave this device's own addresses out."""
        from .local_network import taken_ips
        data = self.coordinator.data
        exceptions = (self.coordinator.range_rule or {}).get("exceptions", [])
        users = [u for u in self.coordinator.users if str(u.get("mac", "")).lower() != exclude]
        clients = [c for c in (data.clients if data else []) if str(c.get("mac", "")).lower() != exclude]
        taken = taken_ips(users, clients, exceptions)
        taken |= {r.get("new_ip", "") for m, r in self.moves.items()
                  if m != exclude and r.get("new_ip")
                  and (r.get("status") in ACTIVE + ("done",) or r.get("can_put_back"))}
        return taken

    def candidates(self) -> list[dict[str, Any]]:
        data = self.coordinator.data
        if not data:
            return []
        found = find_candidates(data.all_clients_enriched(), self.local_net.in_range, self._reservations())
        taken = self._taken()
        out = []
        for c in found:
            rec = self.moves.get(c["mac"], {})
            if rec.get("status") in ACTIVE + ("done",) or rec.get("can_put_back"):
                continue        # on the Moves card instead
            reserved = c.pop("reserved", "")
            # Its own reservation in the range, if nobody else has that address.
            target = reserved if self.local_net.in_range(reserved) and reserved not in self._taken(c["mac"]) else None
            target = target or self.local_net.next_available_ip(c["category"], taken)
            if target:
                taken.add(target)     # each card shows its own address
            out.append({**c, "target_ip": target or "", "has_login": self.logins.has(c["mac"])})
        return out

    # ── planning ─────────────────────────────────────────────────────

    def _device(self, mac: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        data = self.coordinator.data
        client = data.client_by_mac(mac) if data else None
        return client, (data.enrich_client(client) if client else None)

    def _onvif_url(self, mac: str, ip: str) -> str:
        if not self.onvif:
            return ""
        from .camera_net import with_host
        found = self.onvif.result_for(mac, ip) or self.onvif.known_for(mac) or {}
        url = found.get("service_url") or (found.get("xaddrs") or "").split(" ")[0]
        return with_host(url, ip) if url and ip else ""

    def _dvrip_open(self, mac: str) -> bool:
        scan = self.scanner.get_result(mac) if self.scanner else None
        return bool(scan and DVRIP_PORT in (scan.get("open_ports") or []))

    def _target(self, mac: str, category: str) -> str | None:
        reserved = self._reservations().get(mac, "")
        if self.local_net.in_range(reserved) and reserved not in self._taken(mac):
            return reserved          # it was meant to go there, and nobody else has it: keep that address
        return self.local_net.next_available_ip(category, self._taken())

    async def plan(self, mac: str) -> dict[str, Any]:
        """What a move would do, for the approval dialog. Changes nothing."""
        mac = mac.lower()
        client, d = self._device(mac)
        if not client or not d:
            return {"ok": False, "refuse": "offline", "mac": mac,
                    "message": "It isn't connected right now. Utopia moves devices it can see."}
        ip = d.get("ip", "")
        base = {"mac": mac, "name": d.get("name", ""), "ip": ip, "wired": bool(d.get("wired")),
                "is_camera": bool(d.get("is_camera"))}
        if self.local_net.in_range(ip):
            return {**base, "ok": False, "refuse": "already_local",
                    "message": f"It's already on {ip}, in {self.local_net.subnet}.x. Utopia never moves a device "
                               "that's already there."}
        rec = self.moves.get(mac, {})
        if rec.get("status") in ACTIVE:
            return {**base, "ok": False, "refuse": "moving", "message": "A move for it is still under way."}
        if rec.get("can_put_back"):
            return {**base, "ok": False, "refuse": "moving",
                    "message": "An earlier move of it isn't finished. Put it back first, then move it again."}
        target = self._target(mac, d.get("category") or "iot")
        if not target:
            return {**base, "ok": False, "refuse": "no_free_ip",
                    "message": f"There's no free address left in {self.local_net.subnet}.x."}
        url = self._onvif_url(mac, ip)
        can_login = bool(d.get("is_camera") and (url or self._dvrip_open(mac)))
        has_login = self.logins.has(mac)
        steps = [f"Reserve {target} for it on the controller."]
        if can_login:
            steps.append(f"With its camera login, read its network settings. If it has its own static IP, change "
                         f"it on the camera to {target} (it stays static); if it's on DHCP, restart it so it "
                         "picks up the reservation.")
        elif not d.get("wired"):
            steps.append("Reconnect it to Wi-Fi so it asks for its address again.")
        else:
            steps.append("It moves when it next renews its address (within a day) or restarts.")
        steps.append(f"Check the controller sees it on {target}, and that it's cut off from the internet "
                     "(the range rule, or a rule of its own if there's no range rule).")
        return {**base, "ok": True, "refuse": "", "message": "", "target_ip": target,
                "static": None, "method": "camera" if can_login else ("dhcp_reconnect" if not d.get("wired")
                                                                       else "dhcp_renewal"),
                "steps": steps, "needs_login": can_login, "has_login": has_login}

    # ── moving ───────────────────────────────────────────────────────

    async def _session_get(self) -> Any:
        if self._session is None:
            from homeassistant.helpers.aiohttp_client import async_get_clientsession
            self._session = async_get_clientsession(self.hass, verify_ssl=False)
        return self._session

    def _update(self, mac: str, **kw: Any) -> dict[str, Any]:
        rec = self.moves.setdefault(mac, {"mac": mac})
        rec.update(kw, updated=_now_iso())
        return rec

    async def _save(self) -> None:
        await self.local_net.async_save()

    def _spawn(self, mac: str, coro: Any) -> None:
        entry = getattr(self.coordinator, "config_entry", None)
        name = f"unifi_utopia move {mac}"
        if entry is not None:
            task = entry.async_create_background_task(self.hass, coro, name)
        else:
            task = self.hass.async_create_task(coro, name)
        self._tasks[mac] = task

    async def start(self, mac: str, username: str | None = None, password: str | None = None,
                    target_ip: str | None = None) -> dict[str, Any]:
        """Approve a move: checks it again, then runs it in the background.
        A login given here is saved once the camera accepts it."""
        async with self._lock:
            return await self._start(mac.lower(), username, password, target_ip)

    async def _start(self, mac: str, username: str | None, password: str | None,
                     target_ip: str | None = None) -> dict[str, Any]:
        plan = await self.plan(mac)
        if not plan.get("ok"):
            return {"ok": False, "error": plan.get("message", ""), "status": "", "old_ip": plan.get("ip", "")}
        if target_ip and target_ip != plan["target_ip"]:
            # Another move took that address since the dialog opened.
            return {"ok": False, "status": "", "old_ip": plan["ip"],
                    "error": f"{target_ip} has been taken since. It would go to {plan['target_ip']} now: "
                             "open the move again to approve that."}
        _, d = self._device(mac)
        self.moves[mac] = {
            "mac": mac, "name": plan["name"], "category": d.get("category") or "iot", "status": "moving",
            "old_ip": plan["ip"], "new_ip": plan["target_ip"], "method": "", "static": None,
            "message": f"Moving it from {plan['ip']} to {plan['target_ip']}.", "unreachable": None,
            "started": _now_iso(), "updated": _now_iso(), "can_put_back": False, "contained_by": "",
            "wired": plan["wired"], "made_rule": "",
        }
        # Some cheap cameras have no password: a username alone is a login.
        login = (username, password or "") if username else None
        self._spawn(mac, self._run_move(mac, login, d))   # first: a poll never sees it without its task
        await self._save()
        return {"ok": True, "status": "moving", "old_ip": plan["ip"], "new_ip": plan["target_ip"],
                "message": f"Moving {plan['name'] or mac} from {plan['ip']} to {plan['target_ip']}. "
                           "This page shows when it's there."}

    async def _run_move(self, mac: str, login: tuple[str, str] | None, d: dict[str, Any]) -> None:
        from . import camera_net as cn
        rec = self.moves[mac]
        old, new = rec["old_ip"], rec["new_ip"]
        try:
            user = await self.api.get_user_by_mac(mac)
            if not user or not user.get("_id"):
                self._update(mac, status="failed", message="The controller has no record of it, so nothing changed.")
                return
            rec["user_id"] = user["_id"]
            rec["before"] = {"ip": old, "use_fixedip": bool(user.get("use_fixedip")),
                             "fixed_ip": user.get("fixed_ip", "") if user.get("use_fixedip") else "", "net": None}
            saved = self.logins.get(mac)
            login = login or saved
            url = self._onvif_url(mac, old)
            net = None
            if login and url:
                try:
                    net = await cn.OnvifNet(await self._session_get(), url, *login).get_network()
                except cn.LoginRefused:
                    if saved and login == saved:
                        await self.logins.forget(mac)
                    self._update(mac, status="failed",
                                 message="The camera refused that login, so nothing was changed. Utopia stopped "
                                         "there: cameras like this lock you out after a few wrong logins.")
                    return
                except cn.CameraNetError as err:
                    _LOGGER.debug("ONVIF settings of %s not readable: %s", mac, err)
                if net is not None:
                    if login != saved:
                        await self.logins.save(mac, *login)
                    rec["before"]["net"] = {"ip": net.ip, "prefix": net.prefix, "gateway": net.gateway,
                                            "dns": list(net.dns), "dhcp": net.dhcp}
            static = None if net is None or net.dhcp is None else not net.dhcp
            rec["static"] = static
            if static and lan_for(self.coordinator.networks, old, new) is None:
                self._update(mac, status="failed",
                             message=f"It has its own static IP, but Utopia can't tell your network's mask and "
                                     f"gateway for {old} and {new} from the controller, so nothing was changed.")
                return

            # The reservation first, whatever happens next: a device that
            # later asks DHCP lands on the right address. Put back is possible
            # from just before it changes, in case of a restart in between.
            rec["can_put_back"] = True
            await self._save()
            await self.api.set_fixed_ip(user["_id"], new)

            if static:
                await self._set_static(mac, rec, d, login, url)
            elif login and url and net is not None:
                await cn.OnvifNet(await self._session_get(), url, *login).reboot()
                self._update(mac, method="dhcp_reboot", status="waiting", deadline=time.time() + SETTLE_S,
                             message=f"Reserved {new} and restarted it. Waiting for it to come back there.")
            elif not rec.get("wired"):
                await self.api.reconnect_client(mac)
                self._update(mac, method="dhcp_reconnect", status="waiting", deadline=time.time() + SETTLE_S,
                             message=f"Reserved {new} and reconnected it. Waiting for it to show up there.")
            else:
                self._update(mac, method="dhcp_renewal", status="waiting", deadline=None,
                             message=f"Reserved {new}. It moves when it next renews its address (within a day) "
                                     "or restarts.")
        except cn.LoginRefused:
            await self.logins.forget(mac)      # Put back asks for it again rather than retrying it
            self._update(mac, status="failed",
                         message="The camera refused its login part way through, so the move stopped. Utopia didn't "
                                 "try again: cameras like this lock you out after a few wrong logins.")
        except Exception as err:  # never leave a move hanging
            _LOGGER.warning("Moving %s failed: %s", mac, err)
            self._update(mac, status="failed", message=f"The move stopped: {err}")
        finally:
            await self._save()
            self.coordinator.async_update_listeners()

    async def _set_static(self, mac: str, rec: dict[str, Any], d: dict[str, Any], login: tuple[str, str] | None,
                          url: str) -> None:
        """Change the address on the camera itself, keeping it static, with
        the LAN's real mask and gateway. XMEye cameras get DVRIP first: it
        sets address, mask and gateway together, where their ONVIF can keep
        a /24 and leave the camera cut off from the rest of the LAN."""
        from . import camera_net as cn
        old, new = rec["old_ip"], rec["new_ip"]
        prefix, gateway = lan_for(self.coordinator.networks, old, new)
        channel = ""
        if is_xmeye(d) and self._dvrip_open(mac) and not self.logins.dvrip_refused(mac):
            try:
                await cn.dvrip_set_network(old, *login, ip=new, prefix=prefix, gateway=gateway)
                channel = "dvrip"
            except cn.LoginRefused:
                # Newer firmware; ONVIF took the login. Never try DVRIP with it again.
                _LOGGER.debug("DVRIP login refused by %s, using ONVIF", mac)
                await self.logins.mark_dvrip_refused(mac)
            except cn.CameraNetError as err:
                _LOGGER.debug("DVRIP change failed on %s: %s", mac, err)
        unconfirmed = ""
        if not channel:
            onvif = cn.OnvifNet(await self._session_get(), url, *login)
            try:
                if await onvif.set_network(new, prefix, gateway, [gateway] if gateway else []):
                    await onvif.reboot()
            except cn.LoginRefused:
                raise
            except cn.CameraNetError as err:
                # Some cameras switch address before they answer. Whether it
                # took is what the controller and the read-back will show.
                _LOGGER.debug("ONVIF change on %s unconfirmed: %s", mac, err)
                unconfirmed = " The camera didn't confirm the change."
            channel = "onvif"
        self._update(mac, method=f"static_{channel}", channel=channel, status="waiting",
                     deadline=time.time() + SETTLE_S,
                     message=f"Changed its address on the camera to {new} (static, /{prefix}, gateway {gateway}) "
                             f"and reserved it.{unconfirmed} Waiting for it to show up there.")

    # ── each poll: finish, or say what's holding it up ───────────────

    async def on_poll(self, data: Any) -> None:
        running = self._running()
        for mac, rec in list(self.moves.items()):
            if rec.get("status") == "moving" and mac not in running and rec.get("can_put_back"):
                client = data.client_by_mac(mac)
                if client and client.get("ip") == rec.get("new_ip"):
                    self._spawn(mac, self._finish(mac, client))     # cut short, but it got there
                    continue
            if rec.get("status") in ("moving", "putting_back") and mac not in running:
                # Home Assistant restarted or reloaded part way through.
                what = "the move" if rec["status"] == "moving" else "Put back"
                self._update(mac, status="failed", deadline=None,
                             message=f"Home Assistant restarted during {what}, so it may be part done. "
                                     + ("Use Put back to undo what was changed." if rec.get("can_put_back")
                                        else "Nothing had been changed yet."))
                await self._save()
                continue
            if rec.get("status") not in ("moving", "waiting") or mac in running:
                continue
            client = data.client_by_mac(mac)
            if client and client.get("ip") == rec.get("new_ip"):
                self._spawn(mac, self._finish(mac, client))
            elif rec.get("deadline") and time.time() > rec["deadline"]:
                self._spawn(mac, self._overdue(mac))

    def _running(self) -> set[str]:
        return {m for m, t in self._tasks.items() if not t.done()}

    async def _finish(self, mac: str, client: dict[str, Any] | None = None) -> None:
        """It's on its new address: check a static camera kept the LAN's
        mask, make sure it's cut off, and say so with the old and new IP."""
        from . import camera_net as cn
        rec = self.moves[mac]
        old, new = rec["old_ip"], rec["new_ip"]
        lan = lan_for(self.coordinator.networks, old, new)
        try:
            if rec.get("static"):
                problem = await self._read_back(mac, rec)
                if problem:
                    self._update(mac, status="failed", message=problem, deadline=None,
                                 unreachable={"mac": mac, "expected_ip": new, "how": (
                                     f"It may have kept a /24 mask. From a computer with a temporary "
                                     f"{self.local_net.subnet}.250/24 address, open {new} and set its mask "
                                     + (f"to {cn.prefix_to_mask(lan[0])} and its gateway to {lan[1]}"
                                        if lan else "and gateway to your LAN's") +
                                     ", or use Put back from there.")})
                    self._notify(mac, "couldn't be reached on its new address",
                                 f"{rec.get('name') or mac} ({mac}) should be on {new} (was {old}), but Home "
                                 "Assistant can't reach it. Open UniFi Utopia's Local Only page for how to reach it.")
                    return
            # This poll's record of it: the coordinator's data may not be there yet.
            by = self.coordinator.cut_off_by(mac, new, (client or {}).get("network_id", ""),
                                             (client or {}).get("ipv6_addresses") or [])
            if not by:
                result = await self.local_net.block_device_internet(self.api, mac)
                if result.get("ok") and not result.get("existing"):
                    rec["made_rule"] = result.get("rule_id", "") or "made"
                by = "its own rule (no range rule covers it)" if result.get("ok") else ""
            self.local_net.assignments[mac] = {
                "ip": new, "category": rec.get("category", ""), "name": rec.get("name", ""),
                "user_id": rec.get("user_id", ""), "traffic_rule_id": rec.get("made_rule", ""),
                "previous_ip": old, "had_reservation": (rec.get("before") or {}).get("use_fixedip", False),
                "moved": True,
            }
            store = self.coordinator.store
            await store.record_ip_change(mac, old, new, "local_only_move")
            self._update(mac, status="done", deadline=None, contained_by=by,
                         message=f"Moved from {old} to {new}." + ("" if by else
                                  " It isn't cut off from the internet yet: no range rule covers it and its own "
                                  "rule couldn't be made."))
            self.hass.bus.async_fire(f"{DOMAIN}_device_moved", {"mac": mac, "name": rec.get("name", ""),
                                                                  "old_ip": old, "new_ip": new})
            self._notify(mac, f"moved to {new}",
                         f"{rec.get('name') or mac} ({mac}) moved from {old} to {new}. Update Blue Iris or any "
                         "recorder that uses its address.")
        except Exception as err:  # never left "waiting", to be started again on every poll
            _LOGGER.warning("Finishing the move of %s failed: %s", mac, err)
            self._update(mac, status="failed", deadline=None,
                         message=f"It's on {new}, but finishing the move stopped: {err}")
        finally:
            await self._save()
            self.coordinator.async_update_listeners()

    async def _read_back(self, mac: str, rec: dict[str, Any]) -> str:
        """Read a static camera's settings at its new address. A wrong mask on
        an XMEye is fixed over DVRIP. Returns what's wrong, or ""."""
        from . import camera_net as cn
        login = self.logins.get(mac)
        old, new = rec["old_ip"], rec["new_ip"]
        lan = lan_for(self.coordinator.networks, old, new)
        url = self._onvif_url(mac, new)
        if not login or not url or lan is None:
            return ""       # nothing to compare against: never "fix" a mask to a guess
        prefix, gateway = lan
        net = None
        for i in range(READBACK_TRIES):
            try:
                net = await cn.OnvifNet(await self._session_get(), url, *login).get_network()
                break
            except cn.LoginRefused:
                await self.logins.forget(mac)
                return (f"It's on {new}, but it refused its saved login there (forgotten now), so Utopia couldn't "
                        "check its mask.")
            except cn.CameraNetError:
                if i < READBACK_TRIES - 1:
                    await asyncio.sleep(10)
        if net is None:
            return (f"The controller sees it on {new}, but Home Assistant can't reach it there. It may have kept "
                    "a /24 mask.")
        if net.prefix == prefix:
            return ""
        if rec.get("channel") != "dvrip" and self._dvrip_open(mac) and not self.logins.dvrip_refused(mac):
            try:
                await cn.dvrip_set_network(new, *login, ip=new, prefix=prefix, gateway=gateway)
                return ""
            except cn.LoginRefused:
                await self.logins.mark_dvrip_refused(mac)
            except cn.CameraNetError as err:
                _LOGGER.debug("DVRIP mask fix failed on %s: %s", mac, err)
        return f"It's on {new} but with a /{net.prefix} mask, not /{prefix}, so it may not reach the rest of your LAN."

    async def _overdue(self, mac: str) -> None:
        """Still on the old address after SETTLE_S: try the next step once,
        else say what's holding it up."""
        from . import camera_net as cn
        rec = self.moves[mac]
        old, new = rec["old_ip"], rec["new_ip"]
        try:
            login, url = self.logins.get(mac), self._onvif_url(mac, old)
            if rec.get("method") == "dhcp_reconnect" and not rec.get("escalated") and login and url:
                rec["escalated"] = True
                _, d = self._device(mac)
                net = await cn.OnvifNet(await self._session_get(), url, *login).get_network()
                if net.dhcp is False and lan_for(self.coordinator.networks, old, new) is None:
                    self._update(mac, status="waiting", deadline=None,
                                 message=f"It's still on {old}: it has its own static IP, and Utopia can't tell your "
                                         "network's mask and gateway from the controller to change it.")
                    return
                if net.dhcp is False:
                    rec["static"] = True
                    rec.setdefault("before", {})["net"] = {"ip": net.ip, "prefix": net.prefix,
                                                          "gateway": net.gateway, "dns": list(net.dns), "dhcp": False}
                    await self._set_static(mac, rec, d or {}, login, url)
                else:
                    await cn.OnvifNet(await self._session_get(), url, *login).reboot()
                    self._update(mac, method="dhcp_reboot", deadline=time.time() + SETTLE_S,
                                 message=f"It kept {old} after reconnecting, so Utopia restarted it.")
                return
            if rec.get("static"):
                self._update(mac, status="failed", deadline=None,
                             message=f"The camera took the change but the controller doesn't see it on {new}.",
                             unreachable={"mac": mac, "expected_ip": new, "how": (
                                 f"Look for {mac} in UniFi's client list. If it's on {new}/24, reach it from a "
                                 f"computer with a temporary {self.local_net.subnet}.250/24 address.")})
                return
            hint = "" if login else " If it has its own static IP, give its camera login to move it."
            self._update(mac, status="waiting", deadline=None,
                         message=f"It's still on {old}. The {new} reservation is in place: it moves when it next "
                                 f"renews its address (within a day) or restarts.{hint}")
        except cn.LoginRefused:
            await self.logins.forget(mac)
            self._update(mac, status="waiting", deadline=None,
                         message=f"It's still on {old}, and the camera refused its saved login (forgotten now). The "
                                 f"{new} reservation is in place.")
        except Exception as err:
            self._update(mac, status="waiting", deadline=None,
                         message=f"It's still on {old} ({err}). The {new} reservation is in place.")
        finally:
            await self._save()
            self.coordinator.async_update_listeners()

    # ── Put back ─────────────────────────────────────────────────────

    async def put_back(self, mac: str, username: str | None = None, password: str | None = None) -> dict[str, Any]:
        """Undo a move: the old address (static on the camera, or its old
        reservation), and any per-device rule this move made."""
        mac = mac.lower()
        rec = self.moves.get(mac)
        if not rec or not rec.get("can_put_back"):
            return {"ok": False, "error": "There's no move of this device to put back."}
        if mac in self._running():
            return {"ok": False, "error": "A move for it is still under way."}
        login = (username, password or "") if username else None
        if rec.get("static") and not login and not self.logins.has(mac):
            return {"ok": False, "error": "Its camera login is needed to change its address back."}
        self._update(mac, status="putting_back", message=f"Putting it back on {rec['old_ip']}.")
        self._spawn(mac, self._run_put_back(mac, login))
        await self._save()
        return {"ok": True, "status": "putting_back", "old_ip": rec["new_ip"], "new_ip": rec["old_ip"],
                "message": f"Putting {rec.get('name') or mac} back on {rec['old_ip']}."}

    async def _run_put_back(self, mac: str, given: tuple[str, str] | None = None) -> None:
        from . import camera_net as cn
        rec = self.moves[mac]
        before = rec.get("before") or {}
        old, new = rec["old_ip"], rec["new_ip"]
        client, _ = self._device(mac)
        here = (client or {}).get("ip") or new
        notes = []
        login = given or self.logins.get(mac)
        try:
            net = before.get("net")
            if rec.get("static") and net:
                url = self._onvif_url(mac, here)
                if not login or not url:
                    raise cn.CameraNetError("its camera login is needed to change it back")
                if rec.get("channel") == "dvrip":
                    await cn.dvrip_set_network(here, *login, ip=net["ip"], prefix=net["prefix"], gateway=net["gateway"])
                else:
                    onvif = cn.OnvifNet(await self._session_get(), url, *login)
                    if await onvif.set_network(net["ip"], net["prefix"], net["gateway"], net.get("dns") or []):
                        await onvif.reboot()
                if given:
                    await self.logins.save(mac, *given)
            user_id = rec.get("user_id", "")
            if user_id:
                if before.get("use_fixedip") and before.get("fixed_ip"):
                    await self.api.set_fixed_ip(user_id, before["fixed_ip"])
                else:
                    await self.api.clear_fixed_ip(user_id)
            if rec.get("made_rule"):
                await self.local_net.unblock_device_internet(self.api, mac)
            if not rec.get("static"):
                url = self._onvif_url(mac, here)
                if not rec.get("wired"):
                    await self.api.reconnect_client(mac)
                elif login and url:
                    await cn.OnvifNet(await self._session_get(), url, *login).reboot()
                else:
                    notes.append("It goes back when it next renews its address or restarts.")
                if not before.get("use_fixedip"):
                    notes.append("It's on DHCP again, which usually gives it its old address.")
            self.local_net.assignments.pop(mac, None)
            await self.coordinator.store.record_ip_change(mac, new, old, "local_only_put_back")
            self._update(mac, status="put_back", can_put_back=False, deadline=None, made_rule="",
                         message=" ".join([f"Put back on {old}."] + notes))
            self._notify(mac, f"put back on {old}",
                         f"{rec.get('name') or mac} ({mac}) is going back from {new} to {old}. Update Blue Iris or "
                         "any recorder that uses its address.")
        except cn.LoginRefused:
            if not given:
                await self.logins.forget(mac)
            self._update(mac, status="failed",
                         message=f"The camera refused the login, so it's still on {here}. Utopia stopped there: "
                                 "cameras like this lock you out after a few wrong logins. Put back again with its "
                                 "login.")
        except Exception as err:
            _LOGGER.warning("Putting %s back failed: %s", mac, err)
            self._update(mac, status="failed", message=f"Put back stopped: {err}. It may still be on {here}.")
        finally:
            await self._save()
            self.coordinator.async_update_listeners()

    def _notify(self, mac: str, what: str, message: str) -> None:
        from homeassistant.components import persistent_notification
        rec = self.moves.get(mac, {})
        persistent_notification.async_create(self.hass, message, title=f"{rec.get('name') or mac} {what}",
                                             notification_id=f"{DOMAIN}_move_{mac.replace(':', '')}")
