"""WebSocket API for the UniFi Utopia frontend panel."""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant, callback

from .const import DOMAIN, STATE_IGNORED, STATE_QUARANTINED, STATE_TRUSTED

_LOGGER = logging.getLogger(__name__)


def async_register_websocket_commands(hass: HomeAssistant) -> None:
    """Register all WebSocket command handlers."""
    from .usage_report import WS_COMMANDS, counted

    def _reg(handler) -> None:
        # counted() only wraps the tools the opt-in report tracks.
        websocket_api.async_register_command(hass, counted(handler))

    _reg(ws_get_clients)
    _reg(ws_get_overview)
    _reg(ws_get_categories)
    _reg(ws_get_category_clients)
    _reg(ws_set_category)
    _reg(ws_clear_category)
    _reg(ws_get_learned)
    _reg(ws_learned_rule_update)
    _reg(ws_get_suggestions)
    _reg(ws_localnet_status)
    _reg(ws_localnet_assign)
    _reg(ws_localnet_remove)
    _reg(ws_localnet_ensure_rule)
    _reg(ws_localnet_plan)
    _reg(ws_localnet_move)
    _reg(ws_localnet_put_back)
    _reg(ws_localnet_create_range_rule)
    _reg(ws_onvif_discover)
    _reg(ws_onvif_probe)
    _reg(ws_onvif_results)
    _reg(ws_get_recommendations)
    _reg(ws_check_ip_free)
    _reg(ws_deep_scan_unknowns)
    _reg(ws_scan_device)
    _reg(ws_scan_results)
    _reg(ws_block_port)
    _reg(ws_block_ports)
    _reg(ws_firewall_rules_debug)
    _reg(ws_traffic_rules_debug)
    _reg(ws_trust_device)
    _reg(ws_ignore_device)
    _reg(ws_quarantine_device)
    _reg(ws_block_device)
    _reg(ws_unblock_device)
    _reg(ws_reconnect_device)
    _reg(ws_get_miners)
    for handler in WS_COMMANDS:
        websocket_api.async_register_command(hass, handler)
    _LOGGER.debug("WebSocket commands registered")


def _get_coordinator(hass: HomeAssistant):
    """Return the first active coordinator."""
    for _eid, edata in hass.data.get(DOMAIN, {}).items():
        if isinstance(edata, dict) and "coordinator" in edata:
            return edata
    return None


# ── Read-only commands ───────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/clients"}
)
@websocket_api.async_response
async def ws_get_clients(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return all connected clients with enriched data."""
    entry = _get_coordinator(hass)
    if not entry or not entry["coordinator"].data:
        connection.send_result(msg["id"], {"clients": []})
        return

    data = entry["coordinator"].data
    try:
        clients = data.all_clients_enriched()
    except Exception as err:
        _LOGGER.error("Failed to enrich clients: %s", err, exc_info=True)
        clients = []

    # If enrichment returned nothing or crashed, build basic list.
    if not clients and data.clients:
        from .vendor_lookup import lookup_vendor_safe
        for c in data.clients:
            mac = c.get("mac", "")
            mac_lower = mac.lower()
            cat_data = data.categories.get(mac_lower, {})
            clients.append({
                "mac": mac,
                "name": c.get("name") or c.get("hostname") or "",
                "hostname": c.get("hostname", ""),
                "ip": c.get("ip", ""),
                "vendor": c.get("oui") or lookup_vendor_safe(mac),
                "blocked": c.get("blocked", False),
                "wired": c.get("is_wired", False),
                "rssi": c.get("rssi"),
                "essid": c.get("essid", ""),
                "tx_bytes": c.get("tx_bytes"),
                "rx_bytes": c.get("rx_bytes"),
                "state": data.store.get_state(mac),
                "category": cat_data.get("category", "unknown"),
                "category_label": cat_data.get("category_label", "Unknown"),
                "category_icon": cat_data.get("category_icon", "❓"),
                "confidence": cat_data.get("confidence", "low"),
                "suspicious": False,
                "threat_level": "none",
                "suspicion_score": 0,
                "suspicion_flags": [],
                "is_camera": cat_data.get("category") == "camera",
                "ip_history": data.store.get_ip_history(mac),
            })
    connection.send_result(msg["id"], {"clients": clients})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/overview"}
)
@websocket_api.async_response
async def ws_get_overview(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return dashboard overview counts and health."""
    entry = _get_coordinator(hass)
    if not entry or not entry["coordinator"].data:
        connection.send_result(msg["id"], {})
        return

    data = entry["coordinator"].data
    from .device_categorizer import CATEGORY_LABELS, CATEGORY_ICONS
    connection.send_result(msg["id"], {
        "total_clients": data.total_clients,
        "new_count": data.new_count,
        "suspicious_count": data.suspicious_count,
        "blocked_count": data.blocked_count,
        "quarantined_count": len(data.quarantined_macs),
        "trusted_count": data.trusted_count,
        "ignored_count": data.ignored_count,
        "wireless_count": sum(1 for c in data.clients if not c.get("is_wired", False)),
        "wired_count": sum(1 for c in data.clients if c.get("is_wired", False)),
        "threat_events": len(data.threat_events),
        "security_events": data.threat_events[:50],
        "contained_blocks_24h": sum(1 for e in data.security if e.get("ours")),
        "hotspots": data.hotspots[:30],
        "health": data.health,
        "new_devices": [data.enrich_client(c) for c in data.new_devices],
        "suspicious_devices": [
            data.enrich_client(c) for c in data.suspicious_clients
        ],
        "category_counts": data.category_counts,
        "category_labels": CATEGORY_LABELS,
        "category_icons": CATEGORY_ICONS,
    })


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/categories"}
)
@websocket_api.async_response
async def ws_get_categories(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return category counts and metadata."""
    entry = _get_coordinator(hass)
    if not entry or not entry["coordinator"].data:
        connection.send_result(msg["id"], {"categories": {}})
        return

    from .device_categorizer import CATEGORY_LABELS, CATEGORY_ICONS
    data = entry["coordinator"].data
    counts = data.category_counts
    result = {}
    for cat, count in sorted(counts.items(), key=lambda x: -x[1]):
        result[cat] = {
            "count": count,
            "label": CATEGORY_LABELS.get(cat, cat),
            "icon": CATEGORY_ICONS.get(cat, "❓"),
            "show_in_sidebar": count >= 5,
        }
    connection.send_result(msg["id"], {"categories": result})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/category_clients",
        vol.Required("category"): str,
    }
)
@websocket_api.async_response
async def ws_get_category_clients(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return enriched clients for a specific category."""
    entry = _get_coordinator(hass)
    if not entry or not entry["coordinator"].data:
        connection.send_result(msg["id"], {"clients": []})
        return

    data = entry["coordinator"].data
    cat_clients = data.clients_by_category(msg["category"])

    # Build client dicts WITHOUT full enrichment (which can crash).
    # Use raw UniFi data + category info from the categorizer directly.
    from .vendor_lookup import lookup_vendor_safe
    clients = []
    for c in cat_clients:
        mac = c.get("mac", "")
        mac_lower = mac.lower()
        cat_data = data.categories.get(mac_lower, {})
        clients.append({
            "mac": mac,
            "name": c.get("name") or c.get("hostname") or "",
            "hostname": c.get("hostname", ""),
            "ip": c.get("ip", ""),
            "vendor": c.get("oui") or lookup_vendor_safe(mac),
            "blocked": c.get("blocked", False),
            "wired": c.get("is_wired", False),
            "rssi": c.get("rssi"),
            "essid": c.get("essid", ""),
            "tx_bytes": c.get("tx_bytes"),
            "rx_bytes": c.get("rx_bytes"),
            "state": data.store.get_state(mac),
            "category": cat_data.get("category", "unknown"),
            "category_label": cat_data.get("category_label", "Unknown"),
            "category_icon": cat_data.get("category_icon", "❓"),
            "confidence": cat_data.get("confidence", "low"),
            "source": cat_data.get("source", "none"),
            "suspicious": False,
            "threat_level": "none",
            "suspicion_score": 0,
            "suspicion_flags": [],
            "is_camera": cat_data.get("category") == "camera",
            "onvif_manufacturer": cat_data.get("onvif_manufacturer", ""),
            "onvif_model": cat_data.get("onvif_model", ""),
        })
    connection.send_result(msg["id"], {"clients": clients, "category": msg["category"]})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/set_category",
        vol.Required("mac"): str,
        vol.Required("category"): str,
        vol.Optional("name"): str,
    }
)
@websocket_api.async_response
async def ws_set_category(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Manually set a device's category."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Integration not loaded")
        return

    from .device_categorizer import CATEGORY_LABELS
    cat = msg["category"]
    if cat not in CATEGORY_LABELS:
        connection.send_error(msg["id"], "invalid_category", f"Unknown category: {cat}")
        return

    mac = msg["mac"]
    name = msg.get("name")
    await entry["store"].set_manual_category(mac, cat, name=name)

    # Learn from this manual categorization.
    learned_result = {}
    learned = entry.get("learned")
    if learned:
        # Get the device's details for learning.
        data = entry["coordinator"].data
        client = data.client_by_mac(mac) if data else None
        scan = entry.get("scanner")
        scan_result = scan.get_result(mac.lower()) if scan else None

        learned_result = await learned.learn_from_device(
            cat,
            mac=mac,
            vendor=client.get("oui", "") if client else "",
            hostname=(client.get("hostname") or client.get("name", "")) if client else "",
            open_ports=scan_result.get("open_ports") if scan_result else None,
        )

    await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], {
        "ok": True, "mac": mac, "category": cat,
        "learned": learned_result,
    })


# ── Learning engine ──────────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/learned_rules"}
)
@websocket_api.async_response
async def ws_get_learned(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return all learned pattern rules."""
    entry = _get_coordinator(hass)
    learned = entry.get("learned") if entry else None
    if not learned:
        connection.send_result(msg["id"], {"rules": {}, "total_rules": 0})
        return
    connection.send_result(msg["id"], learned.rules_summary)


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/learned_rule_update",
        vol.Required("kind"): vol.In(["vendor", "hostname", "mac", "port"]),
        vol.Required("key"): str,
        # Omit (or null) to delete the rule.
        vol.Optional("category"): vol.Any(None, str),
    }
)
@websocket_api.async_response
async def ws_learned_rule_update(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Change a learned rule's category, or delete it."""
    entry = _get_coordinator(hass)
    learned = entry.get("learned") if entry else None
    if not learned:
        connection.send_error(msg["id"], "not_ready", "Learning engine not loaded")
        return
    from .device_categorizer import CATEGORY_LABELS
    cat = msg.get("category")
    if cat is not None and cat not in CATEGORY_LABELS:
        connection.send_error(msg["id"], "invalid_category", f"Unknown category: {cat}")
        return
    if not await learned.update_rule(msg["kind"], msg["key"], cat):
        connection.send_error(msg["id"], "not_found", "No such rule")
        return
    await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], {"ok": True, **learned.rules_summary})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/suggestions"}
)
@websocket_api.async_response
async def ws_get_suggestions(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return uncategorized devices that match learned patterns."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("learned") or not entry["coordinator"].data:
        connection.send_result(msg["id"], {"suggestions": []})
        return

    from .vendor_lookup import lookup_vendor_safe
    data = entry["coordinator"].data
    scanner = entry.get("scanner")

    # Build basic device info for matching.
    devices = []
    for c in data.clients:
        mac = c.get("mac", "").lower()
        cat_data = data.categories.get(mac, {})
        scan_data = scanner.get_result(mac) if scanner else None
        devices.append({
            "mac": c.get("mac", ""),
            "name": c.get("name") or c.get("hostname") or "",
            "hostname": c.get("hostname", ""),
            "ip": c.get("ip", ""),
            "vendor": c.get("oui") or lookup_vendor_safe(c.get("mac", "")),
            "category": cat_data.get("category", "unknown"),
            "scan_result": scan_data or {},
        })

    suggestions = entry["learned"].get_suggestions(devices)
    connection.send_result(msg["id"], {
        "suggestions": suggestions,
        "count": len(suggestions),
    })


# ── ONVIF discovery & probe ───────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/onvif_discover"}
)
@websocket_api.async_response
async def ws_onvif_discover(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Run ONVIF WS-Discovery and probe all found cameras."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("onvif"):
        connection.send_error(msg["id"], "not_ready", "ONVIF probe not available")
        return
    results = await entry["onvif"].discover_and_probe_all()
    connection.send_result(msg["id"], {
        "count": len(results),
        "devices": results,
    })


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/onvif_probe",
        vol.Required("ip"): str,
    }
)
@websocket_api.async_response
async def ws_onvif_probe(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Probe a single IP for ONVIF device information."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("onvif"):
        connection.send_error(msg["id"], "not_ready", "ONVIF probe not available")
        return
    result = await entry["onvif"].probe_ip(msg["ip"])
    connection.send_result(msg["id"], result)


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/onvif_results"}
)
@websocket_api.async_response
async def ws_onvif_results(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return all cached ONVIF probe results."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("onvif"):
        connection.send_result(msg["id"], {"results": {}, "discovered": []})
        return
    onvif = entry["onvif"]
    connection.send_result(msg["id"], {
        "results": onvif.cache,
        "discovered": onvif.discovered_devices,
    })


# ── Recommendations ──────────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/recommendations"}
)
@websocket_api.async_response
async def ws_get_recommendations(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return security recommendations for all devices + network-wide."""
    entry = _get_coordinator(hass)
    if not entry or not entry["coordinator"].data:
        connection.send_result(msg["id"], {"device_recs": {}, "network_recs": []})
        return

    from .recommendations import generate_recommendations, generate_network_recommendations

    data = entry["coordinator"].data
    scanner = entry.get("scanner")
    local_net = entry.get("local_net")
    local_prefix = local_net.subnet if local_net else "192.168.2"

    # Per-device recommendations.
    device_recs: dict[str, list] = {}
    for client in data.clients:
        enriched = data.enrich_client(client)
        mac = enriched.get("mac", "").lower()
        # Attach scan results if available.
        if scanner:
            scan = scanner.get_result(mac)
            if scan:
                enriched["scan_result"] = scan
        recs = generate_recommendations(enriched, local_prefix=local_prefix)
        if recs:
            device_recs[mac] = recs

    # Network-wide recommendations.
    fw_exists = False
    if local_net:
        coord = entry["coordinator"]
        fw_status = await local_net.get_firewall_status(
            entry["api"], coord.range_rule, lambda mac, ip: bool(coord.cut_off_by(mac, ip)))
        # "enabled" is only present once devices are assigned; it means every
        # assigned device has its block rule.
        fw_exists = fw_status.get("enabled", True)

    all_enriched = data.all_clients_enriched()
    if scanner:
        for d in all_enriched:
            scan = scanner.get_result(d.get("mac", "").lower())
            if scan:
                d["scan_result"] = scan

    network_recs = generate_network_recommendations(
        all_enriched, firewall_exists=fw_exists, local_prefix=local_prefix,
        hotspots=data.hotspots,
    )

    connection.send_result(msg["id"], {
        "device_recs": device_recs,
        "network_recs": network_recs,
        "total_device_recs": sum(len(r) for r in device_recs.values()),
        "critical_count": sum(1 for recs in device_recs.values() for r in recs if r["priority"] == "critical"),
        "high_count": sum(1 for recs in device_recs.values() for r in recs if r["priority"] == "high"),
    })


# ── IP availability check ────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/check_ip",
        vol.Required("ip"): str,
    }
)
@websocket_api.async_response
async def ws_check_ip_free(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Check if an IP address is truly free — ping, reservations, clients, history."""
    import asyncio

    import ipaddress

    try:
        ip = str(ipaddress.IPv4Address(msg["ip"].strip()))
    except ValueError:
        connection.send_error(msg["id"], "invalid_ip", f"Not a valid IPv4 address: {msg['ip']}")
        return

    entry = _get_coordinator(hass)
    checks: list[dict] = []
    is_free = True

    # 1. Ping test.
    try:
        proc = await asyncio.create_subprocess_exec(
            "ping", "-c", "1", "-W", "2", ip,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
        ping_ok = proc.returncode == 0
        checks.append({
            "check": "Ping",
            "result": "Responds" if ping_ok else "No response",
            "free": not ping_ok,
            "icon": "🔴" if ping_ok else "✅",
        })
        if ping_ok:
            is_free = False
    except Exception:
        checks.append({"check": "Ping", "result": "Could not ping", "free": True, "icon": "⚠"})

    if entry and entry["coordinator"].data:
        data = entry["coordinator"].data

        # 2. Check active clients — is any device currently using this IP?
        current_user = None
        for c in data.clients:
            if c.get("ip") == ip:
                current_user = {
                    "mac": c.get("mac", ""),
                    "name": c.get("name") or c.get("hostname") or "",
                    "vendor": c.get("oui", ""),
                }
                break
        if current_user:
            checks.append({
                "check": "Active client",
                "result": f"In use by {current_user['name'] or current_user['mac']} ({current_user['vendor']})",
                "free": False,
                "icon": "🔴",
            })
            is_free = False
        else:
            checks.append({"check": "Active client", "result": "No device using this IP", "free": True, "icon": "✅"})

        # 3. Check UniFi DHCP reservations.
        try:
            users = await entry["api"].get_all_users()
            reserved_by = None
            for u in users:
                if u.get("use_fixedip") and u.get("fixed_ip") == ip:
                    reserved_by = {
                        "mac": u.get("mac", ""),
                        "name": u.get("name") or u.get("hostname") or "",
                    }
                    break
            if reserved_by:
                checks.append({
                    "check": "DHCP reservation",
                    "result": f"Reserved for {reserved_by['name'] or reserved_by['mac']}",
                    "free": False,
                    "icon": "🔴",
                })
                is_free = False
            else:
                checks.append({"check": "DHCP reservation", "result": "No reservation", "free": True, "icon": "✅"})
        except Exception as err:
            checks.append({"check": "DHCP reservation", "result": f"Could not check: {err}", "free": True, "icon": "⚠"})

        # 4. Check our local-only assignments.
        local_net = entry.get("local_net")
        if local_net:
            assigned = None
            for mac, info in local_net.assignments.items():
                if info.get("ip") == ip:
                    assigned = {"mac": mac, "name": info.get("name", "")}
                    break
            if assigned:
                checks.append({
                    "check": "Local-only assignment",
                    "result": f"Assigned to {assigned['name'] or assigned['mac']}",
                    "free": False,
                    "icon": "🔴",
                })
                is_free = False
            else:
                checks.append({"check": "Local-only assignment", "result": "Not assigned", "free": True, "icon": "✅"})

        # 5. Check IP history — has any device previously used this IP?
        store = entry.get("store")
        if store:
            history_hits = []
            for mac, dev_data in store.devices.items():
                for h in dev_data.get("ip_history", []):
                    if h.get("ip") == ip:
                        history_hits.append({
                            "mac": mac,
                            "name": dev_data.get("name", ""),
                            "until": h.get("until", "?"),
                        })
                if dev_data.get("current_ip") == ip:
                    history_hits.append({
                        "mac": mac,
                        "name": dev_data.get("name", ""),
                        "until": "current in store",
                    })
            if history_hits:
                desc = "; ".join(f"{h['name'] or h['mac']} (until {h['until']})" for h in history_hits[:3])
                checks.append({
                    "check": "IP history",
                    "result": f"Previously used by: {desc}",
                    "free": True,  # History doesn't block, just informational.
                    "icon": "ℹ️",
                })
            else:
                checks.append({"check": "IP history", "result": "No previous usage recorded", "free": True, "icon": "✅"})

    # 6. Check if IP is in a reserved range (gateway, broadcast, etc.)
    parts = ip.split(".")
    if len(parts) == 4:
        last = int(parts[3])
        if last in (0, 1, 255):
            checks.append({
                "check": "Reserved address",
                "result": f".{last} is reserved (gateway/broadcast)",
                "free": False,
                "icon": "🔴",
            })
            is_free = False
        else:
            checks.append({"check": "Reserved address", "result": "Not a reserved address", "free": True, "icon": "✅"})

    connection.send_result(msg["id"], {
        "ip": ip,
        "is_free": is_free,
        "checks": checks,
        "summary": "✅ IP is free" if is_free else "🔴 IP is NOT free",
    })


# ── Deep scan (Quantify) ─────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/deep_scan_unknowns"}
)
@websocket_api.async_response
async def ws_deep_scan_unknowns(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Deep-scan all unknown/uncategorized devices using multiple techniques."""
    entry = _get_coordinator(hass)
    if not entry or not entry["coordinator"].data:
        connection.send_result(msg["id"], {"scanned": 0, "identified": 0})
        return

    connection.send_result(msg["id"], await run_quantify(hass, entry))


async def run_quantify(hass: HomeAssistant, entry: dict) -> dict[str, Any]:
    """Quantify: deep-scan every unknown device. Shared by the panel button
    and the unifi_utopia.run_quantify service."""
    from .deep_scan import deep_scan_multiple
    from .vendor_lookup import lookup_vendor_safe

    data = entry["coordinator"].data
    store = entry["store"]

    # Find all unknown devices with IPs.
    targets = []
    scanner = entry.get("scanner")

    for c in data.clients:
        mac = c.get("mac", "").lower()
        ip = c.get("ip", "")
        cat = data.categories.get(mac, {}).get("category", "unknown")
        if ip and cat == "unknown":
            # Pass all available UniFi data to give the scanner more context.
            scan_result = scanner.get_result(mac) if scanner else None
            targets.append({
                "ip": ip, "mac": mac,
                "vendor": c.get("oui") or lookup_vendor_safe(mac),
                "hostname": c.get("hostname") or c.get("name") or "",
                "is_wired": c.get("is_wired", False),
                "open_ports": scan_result.get("open_ports", []) if scan_result else [],
            })

    _LOGGER.info("Quantify: deep-scanning %d unknown devices", len(targets))

    # Run deep scan.
    from homeassistant.components import zeroconf
    aiozc = await zeroconf.async_get_async_instance(hass)
    results = await deep_scan_multiple(targets, aiozc=aiozc)

    # Only high-confidence guesses are applied, and none of them train the
    # learner. Anything weaker is kept as a suggestion the user can accept.
    identified = 0
    suggested = 0
    for mac, result in results.items():
        best = result.get("best_guess", "unknown")
        if best == "unknown":
            continue
        confidence = result.get("best_confidence", "low")
        if confidence == "high":
            await store.set_manual_category(mac, best)
            identified += 1
        else:
            await store.set_suggestion(
                mac, best, confidence=confidence,
                description=result.get("best_description", ""),
            )
            suggested += 1

    if identified or suggested:
        await entry["coordinator"].async_request_refresh()

    names = {c.get("mac", "").lower(): c.get("name") or c.get("hostname") or "" for c in data.clients}
    ips = {t["mac"]: t["ip"] for t in targets}
    return {
        "scanned": len(results),
        "identified": identified,
        "suggested": suggested,
        "results": {mac: {
            "name": names.get(mac, ""),
            "ip": ips.get(mac, ""),
            "best_guess": r.get("best_guess", "unknown"),
            "best_confidence": r.get("best_confidence", "low"),
            "best_description": r.get("best_description", ""),
            "applied": r.get("best_guess") != "unknown" and r.get("best_confidence") == "high",
            "techniques_used": list(r.get("techniques", {}).keys()),
        } for mac, r in results.items()},
    }


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/clear_category",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_clear_category(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Drop a manual category override so automatic detection takes over again."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Integration not loaded")
        return
    await entry["store"].clear_manual_category(msg["mac"])
    await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], {"ok": True, "mac": msg["mac"]})


# ── Port scanner commands ─────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/scan_device",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_scan_device(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Trigger a port scan on a specific device."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Not loaded")
        return

    scanner = entry.get("scanner")
    if not scanner:
        connection.send_error(msg["id"], "no_scanner", "Port scanner not available")
        return

    # Find the device's IP.
    data = entry["coordinator"].data
    if not data:
        connection.send_error(msg["id"], "no_data", "No client data")
        return

    client = data.client_by_mac(msg["mac"])
    if not client:
        connection.send_error(msg["id"], "not_found", f"Device {msg['mac']} not found")
        return

    ip = client.get("ip", "")
    if not ip:
        connection.send_error(msg["id"], "no_ip", "Device has no IP address")
        return

    result = await scanner.scan_device(ip, msg["mac"])
    connection.send_result(msg["id"], result)


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/scan_results"}
)
@websocket_api.async_response
async def ws_scan_results(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return all cached scan results."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("scanner"):
        connection.send_result(msg["id"], {"results": {}})
        return

    connection.send_result(msg["id"], {"results": entry["scanner"].cache})


# ── Per-MAC port blocking ─────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/block_port",
        vol.Required("mac"): str,
        vol.Required("port"): int,
        vol.Optional("protocol", default="tcp"): str,
    }
)
@websocket_api.async_response
async def ws_block_port(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Block a single port for a specific device."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Not loaded")
        return
    try:
        result = await entry["api"].block_port_for_mac(
            msg["mac"], msg["port"], protocol=msg.get("protocol", "tcp")
        )
        connection.send_result(msg["id"], {"ok": True, "mac": msg["mac"], "port": msg["port"]})
    except Exception as err:
        connection.send_error(msg["id"], "failed", str(err))


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/block_ports",
        vol.Required("mac"): str,
        vol.Required("ports"): [int],
        vol.Optional("protocol", default="tcp"): str,
    }
)
@websocket_api.async_response
async def ws_block_ports(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Block multiple ports for a specific device in one rule."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Not loaded")
        return
    try:
        result = await entry["api"].block_ports_for_mac(
            msg["mac"], msg["ports"], protocol=msg.get("protocol", "tcp")
        )
        connection.send_result(msg["id"], {"ok": True, "mac": msg["mac"], "ports": msg["ports"]})
    except Exception as err:
        connection.send_error(msg["id"], "failed", str(err))


# ── Local network commands ────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/localnet_status"}
)
@websocket_api.async_response
async def ws_localnet_status(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return local-network assignments, IP ranges, and firewall status."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_result(msg["id"], {})
        return

    local_net = entry.get("local_net")
    if not local_net:
        connection.send_result(msg["id"], {"error": "Local network manager not loaded"})
        return

    coord = entry["coordinator"]
    data = coord.data
    cut_off = lambda mac, ip: bool(coord.cut_off_by(mac, ip))  # noqa: E731
    fw_status = await local_net.get_firewall_status(entry["api"], coord.range_rule, cut_off)
    mover = entry.get("mover")
    from .local_network import taken_ips
    rr = coord.range_rule
    taken = taken_ips(coord.users, data.clients if data else [], (rr or {}).get("exceptions", []))

    range_rule = None
    suggested = []
    if data:
        from .firewall_rules import blocking_rule
        covered = []
        for client in data.clients:
            mac, ip = client.get("mac", "").lower(), client.get("ip", "")
            # cut_off_by also rules out a device that has a global IPv6 address.
            rule = blocking_rule(coord.firewall, ip, mac, client.get("network_id", "")) \
                if rr and coord.cut_off_by(mac, ip) else None
            if rule is not None and rule.id == rr["id"]:
                e = data.enrich_client(client)
                covered.append({"mac": mac, "name": e.get("name", ""), "ip": ip,
                                "category_label": e.get("category_label", ""), "containment": e.get("containment")})
            elif not rr and local_net.in_range(ip):
                e = data.enrich_client(client)
                if e.get("category") == "nas" or any(w in f"{e.get('name', '')} {e.get('vendor', '')}".lower()
                                                     for w in ("unas", "synology", "qnap", "nas")):
                    suggested.append({"ip": ip, "name": e.get("name") or mac,
                                      "reason": "A NAS: its updates, and any cloud backup, need the internet"})
        if rr:
            covered.sort(key=lambda c: [int(x) for x in c["ip"].split(".")] if c["ip"].count(".") == 3 else [0])
            range_rule = {k: rr[k] for k in ("name", "rule_index", "cidr", "source")}
            range_rule["exceptions"] = [{k: e[k] for k in ("name", "address", "rule_index")} for e in rr["exceptions"]]
            range_rule["covered"] = covered

    connection.send_result(msg["id"], {
        "assignments": local_net.assignments,
        "ranges": local_net.get_range_info(taken),
        "firewall": fw_status,
        "subnet": local_net.cidr,
        "prefix": local_net.subnet,
        "range_rule": range_rule,
        "create_rule": {
            "possible": rr is None and not coord.zone_based and bool(data),
            "cidr": local_net.cidr,
            "suggested_exceptions": suggested,
            "message": ("Your controller uses zone-based firewall policies. Add a policy there that blocks "
                        f"{local_net.cidr} from the External zone." if rr is None and coord.zone_based else ""),
        },
        "per_device": {"count": fw_status.get("per_device_rules", 0), "total": len(local_net.assignments)},
        "candidates": mover.candidates() if mover else [],
        "moves": mover.public_moves() if mover else {},
        "drift": local_net.drift,
    })


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/localnet_assign",
        vol.Required("mac"): str,
        vol.Required("category"): str,
        vol.Optional("name"): str,
    }
)
@websocket_api.async_response
async def ws_localnet_assign(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Assign a device to the local-only subnet."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("local_net"):
        connection.send_error(msg["id"], "not_ready", "Not loaded")
        return

    # 0.4.4: the same approved move as the panel's dialog (device_move.py).
    if entry.get("mover"):
        result = await entry["mover"].start(msg["mac"])
        if result.get("ok"):
            result["ip"] = result.get("new_ip", "")
        connection.send_result(msg["id"], result)
        return
    from .local_network import taken_ips
    coord = entry["coordinator"]
    result = await entry["local_net"].assign_local_ip(
        entry["api"], msg["mac"], msg["category"], msg.get("name", ""),
        store=entry.get("store"),
        taken=taken_ips(coord.users, coord.data.clients if coord.data else []),
    )
    if result.get("ok"):
        await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], result)


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/localnet_remove",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_localnet_remove(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Remove a device from the local-only subnet."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("local_net"):
        connection.send_error(msg["id"], "not_ready", "Not loaded")
        return

    result = await entry["local_net"].remove_assignment(entry["api"], msg["mac"])
    if result.get("ok"):
        await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], result)


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/localnet_ensure_rule"}
)
@websocket_api.async_response
async def ws_localnet_ensure_rule(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Create or verify the WAN-block firewall rule."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("local_net"):
        connection.send_error(msg["id"], "not_ready", "Not loaded")
        return

    coord = entry["coordinator"]
    result = await entry["local_net"].ensure_firewall_rule(
        entry["api"], lambda mac, ip: bool(coord.cut_off_by(mac, ip)))
    connection.send_result(msg["id"], result)


def _mover(hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict) -> Any:
    entry = _get_coordinator(hass)
    if not entry or not entry.get("mover"):
        connection.send_error(msg["id"], "not_ready", "Not loaded")
        return None
    return entry["mover"]


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/localnet_plan", vol.Required("mac"): str}
)
@websocket_api.async_response
async def ws_localnet_plan(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """What moving a device into the local-only range would do. Changes nothing."""
    mover = _mover(hass, connection, msg)
    if mover:
        connection.send_result(msg["id"], await mover.plan(msg["mac"]))


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/localnet_move",
        vol.Required("mac"): str,
        vol.Optional("username"): str,
        vol.Optional("password"): str,
        vol.Optional("target_ip"): str,
    }
)
@websocket_api.async_response
async def ws_localnet_move(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Approve a move into the local-only range. A camera login given here is
    saved in Home Assistant once the camera accepts it."""
    mover = _mover(hass, connection, msg)
    if mover:
        connection.send_result(msg["id"], await mover.start(msg["mac"], msg.get("username"), msg.get("password"),
                                                            msg.get("target_ip")))


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/localnet_put_back",
        vol.Required("mac"): str,
        vol.Optional("username"): str,
        vol.Optional("password"): str,
    }
)
@websocket_api.async_response
async def ws_localnet_put_back(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Undo a move: the old address, and any per-device rule the move made."""
    mover = _mover(hass, connection, msg)
    if mover:
        connection.send_result(msg["id"], await mover.put_back(msg["mac"], msg.get("username"), msg.get("password")))


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/localnet_create_range_rule",
        vol.Optional("exceptions", default=[]): [str],
    }
)
@websocket_api.async_response
async def ws_localnet_create_range_rule(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Create the controller rule that cuts the local-only range off the
    internet, with an accept above it for each exception address."""
    entry = _get_coordinator(hass)
    if not entry or not entry.get("local_net"):
        connection.send_error(msg["id"], "not_ready", "Not loaded")
        return
    coord = entry["coordinator"]
    if coord.zone_based:
        connection.send_result(msg["id"], {"ok": False, "error": "Zone-based firewall: add the policy in UniFi Network."})
        return
    names = {}
    for c in coord.data.clients if coord.data else []:
        names[c.get("ip", "")] = coord.data.enrich_client(c).get("name", "")
    exceptions = [{"ip": ip, "name": names.get(ip, "")} for ip in msg.get("exceptions", [])]
    result = await entry["local_net"].create_range_rule(entry["api"], exceptions)
    # Read the rules again now rather than in five minutes.
    import time as _time
    await coord._refresh_controller_config(_time.time(), coord.data.clients if coord.data else [], force=True)
    await coord.async_request_refresh()
    connection.send_result(msg["id"], result)


# ── Firewall debug ───────────────────────────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/firewall_rules_debug"}
)
@websocket_api.async_response
async def ws_firewall_rules_debug(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return existing firewall rules for diagnostic purposes (read-only)."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_result(msg["id"], {"rules": []})
        return
    try:
        rules = await entry["api"].get_firewall_rules()
        # Only return safe fields — no credentials or sensitive data.
        safe_rules = [
            {
                "_id": r.get("_id", ""),
                "name": r.get("name", ""),
                "enabled": r.get("enabled"),
                "action": r.get("action", ""),
                "ruleset": r.get("ruleset", ""),
                "protocol": r.get("protocol", ""),
                "src_address": r.get("src_address", ""),
                "dst_address": r.get("dst_address", ""),
                "dst_port": r.get("dst_port", ""),
                "src_mac_address": r.get("src_mac_address", ""),
                "rule_index": r.get("rule_index"),
                "site_id": r.get("site_id", ""),
            }
            for r in rules
        ]
        connection.send_result(msg["id"], {"rules": safe_rules, "count": len(rules)})
    except Exception as err:
        connection.send_result(msg["id"], {"rules": [], "error": str(err)})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/traffic_rules_debug"}
)
@websocket_api.async_response
async def ws_traffic_rules_debug(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return existing v2 traffic rules for diagnostics."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_result(msg["id"], {"rules": [], "error": "not loaded"})
        return
    try:
        rules = await entry["api"].get_traffic_rules()
        connection.send_result(msg["id"], {"rules": rules, "count": len(rules)})
    except Exception as err:
        # Also try to get the raw response for debugging
        connection.send_result(msg["id"], {"rules": [], "error": str(err)})


# ── Write commands (require action mode) ─────────────────────────────


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/trust",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_trust_device(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Trust a device and unblock it."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Integration not loaded")
        return
    mac = msg["mac"]
    from .policy import trust
    await trust(entry, mac)
    connection.send_result(msg["id"], {"ok": True, "mac": mac, "state": "trusted"})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/ignore",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_ignore_device(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Ignore a device."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Integration not loaded")
        return
    mac = msg["mac"]
    await entry["store"].set_state(mac, STATE_IGNORED)
    await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], {"ok": True, "mac": mac, "state": "ignored"})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/quarantine",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_quarantine_device(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Quarantine and block a device."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Integration not loaded")
        return
    mac = msg["mac"]
    await entry["store"].set_state(mac, STATE_QUARANTINED)
    await entry["api"].block_client(mac)
    await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], {"ok": True, "mac": mac, "state": "quarantined"})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/block",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_block_device(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Block a device on the controller."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Integration not loaded")
        return
    mac = msg["mac"]
    await entry["api"].block_client(mac)
    await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], {"ok": True, "mac": mac})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/unblock",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_unblock_device(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Unblock a device on the controller."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Integration not loaded")
        return
    mac = msg["mac"]
    await entry["api"].unblock_client(mac)
    await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], {"ok": True, "mac": mac})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {
        vol.Required("type"): "unifi_utopia/reconnect",
        vol.Required("mac"): str,
    }
)
@websocket_api.async_response
async def ws_reconnect_device(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Force-reconnect a device."""
    entry = _get_coordinator(hass)
    if not entry:
        connection.send_error(msg["id"], "not_ready", "Integration not loaded")
        return
    mac = msg["mac"]
    await entry["api"].reconnect_client(mac)
    await entry["coordinator"].async_request_refresh()
    connection.send_result(msg["id"], {"ok": True, "mac": mac})


@websocket_api.require_admin
@websocket_api.websocket_command(
    {vol.Required("type"): "unifi_utopia/miners"}
)
@websocket_api.async_response
async def ws_get_miners(
    hass: HomeAssistant, connection: websocket_api.ActiveConnection, msg: dict
) -> None:
    """Return discovered crypto miners + profitability summary."""
    entry = _get_coordinator(hass)
    if not entry or not entry["coordinator"].data:
        connection.send_result(msg["id"], {"rigs": [], "summary": {}})
        return

    from .miners import ELECTRICITY_COST_USD_PER_KWH

    rigs = entry["coordinator"].data.miners or []
    summary = {
        "rig_count": len(rigs),
        "reachable": sum(1 for r in rigs if r.get("reachable")),
        "total_hashrate_hs": sum(r.get("hashrate_hs", 0) for r in rigs),
        "total_power_w": round(sum(r.get("power_w", 0) for r in rigs), 1),
        "revenue_usd_day": round(sum(r.get("revenue_usd_day", 0) for r in rigs), 2),
        "cost_usd_day": round(sum(r.get("cost_usd_day", 0) for r in rigs), 2),
        "profit_usd_day": round(sum(r.get("profit_usd_day", 0) for r in rigs), 2),
        "electricity_usd_per_kwh": ELECTRICITY_COST_USD_PER_KWH,
    }
    connection.send_result(msg["id"], {"rigs": rigs, "summary": summary})
