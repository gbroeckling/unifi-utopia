# UniFi Utopia

**Network device security for Home Assistant — see everything, control everything.**

UniFi Utopia is a Home Assistant custom integration that connects to your UniFi OS controller (UCG Max, UDM, UDM Pro, etc.) to give you complete visibility into every device on your network. It identifies, categorizes, and helps you isolate IoT devices — especially cheap IP cameras that phone home to cloud servers you don't control.

If you have Hikvision, Dahua, XMEye, or other budget cameras on your network, those devices are almost certainly calling home to Chinese cloud servers, often through undocumented backdoor ports. UniFi Utopia finds them, tells you exactly what they are doing, and gives you the tools to shut it down — all from a sidebar panel inside Home Assistant.

---

## Screenshots

| Sidebar Panel | Device Detail | Security Dashboard |
|:---:|:---:|:---:|
| ![Sidebar Panel](https://raw.githubusercontent.com/gbroeckling/unifi-utopia/main/screenshots/panel-overview.png) | ![Device Detail](https://raw.githubusercontent.com/gbroeckling/unifi-utopia/main/screenshots/device-detail.png) | ![Security Dashboard](https://raw.githubusercontent.com/gbroeckling/unifi-utopia/main/screenshots/security-dashboard.png) |

| Port Scan Results | ONVIF Discovery | Suspicious Traffic |
|:---:|:---:|:---:|
| ![Port Scan](https://raw.githubusercontent.com/gbroeckling/unifi-utopia/main/screenshots/port-scan.png) | ![ONVIF](https://raw.githubusercontent.com/gbroeckling/unifi-utopia/main/screenshots/onvif-discovery.png) | ![Suspicious](https://raw.githubusercontent.com/gbroeckling/unifi-utopia/main/screenshots/suspicious-traffic.png) |

---

## Features

### Sidebar Panel
A dedicated sidebar panel in Home Assistant gives you a single-pane view of your entire network. The panel opens in **read-only mode** by default — you can browse, scan, and review without risk. Toggle **Action Mode** to make changes like blocking devices, changing categories, or assigning local-only IPs.

### Device Categorization
Every device on your network is automatically classified into one of 16 categories:

| Category | Description | Category | Description |
|----------|-------------|----------|-------------|
| Camera | IP cameras, DVRs, NVRs | Smart Speaker | Echo, Nest, HomePod |
| Computer | Desktops, laptops | Streaming | Roku, Chromecast, Fire TV |
| Phone | Smartphones | Gaming | Consoles, gaming PCs |
| Tablet | Tablets, iPads | Printer | Printers, scanners |
| ESPHome | ESP32/ESP8266 devices | Networking | Routers, switches, APs |
| Smart Light | WLED, Govee, Hue | Crypto | Miners, ASIC devices |
| HA Device | Home Assistant instances | IoT | Generic smart home |
| NAS | Synology, QNAP, TrueNAS | Unknown | Unidentified devices |

Classification uses a 10-level priority system: manual override, ONVIF probe, port scan results, vendor OUI, chip vendor analysis, hostname patterns, vendor mapping, DPI traffic, learned patterns, and finally unknown.

### Learning Engine
When you manually categorize a device, UniFi Utopia learns from it. It extracts the vendor string, hostname prefix, MAC prefix, and open port signature, then automatically applies those patterns to other uncategorized devices. Categorize one Hikvision camera and every other Hikvision on your network gets tagged automatically.

### Port Scanner
A targeted TCP connect scanner checks approximately 120 ports on each device, focused on the ports that actually matter for device identification and security. Not a general-purpose Nmap clone — this scanner knows what camera ports look like:

- **Camera protocols** — RTSP (554), RTMP (1935), ONVIF (3702, 8899)
- **Vendor-specific** — Hikvision SDK (8000, 9527), Dahua (37777, 37778), XMEye (34567, 34568), Reolink (9000, 32100)
- **Cloud/P2P relay** — ports cameras use to phone home (6789, 19000, 15000, 20000)
- **Backdoors** — Dahua debug port (9530), insecure Telnet (23, 2323)
- **Everything else** — SSH, HTTP, SMB, MQTT, ESPHome, Plex, crypto mining, and more

Scan results are cached and persist across Home Assistant restarts. A 5-minute cooldown prevents rescanning the same device.

### ONVIF Discovery
Uses the ONVIF protocol to definitively identify cameras. Instead of guessing from MAC addresses, it asks each device directly: "What are you?" Returns the exact manufacturer, model, firmware version, and serial number. This is how professional NVR software discovers cameras — no guesswork involved.

### Suspicious Traffic Analysis
A 13-point heuristic scoring system flags devices that warrant review:

- Randomized/locally-administered MAC address
- Unknown vendor (not in OUI table)
- No hostname reported
- First seen very recently (probe behavior)
- Extremely high bandwidth usage
- Very short uptime (hit-and-run connection)
- Anomalous wireless signal strength
- Previously blocked on the controller
- Guest network with high traffic (data exfiltration pattern)
- Known camera vendor with internet access
- And more

Devices scoring above the threshold are flagged for your attention.

### Camera Vendor Detection
Identifies 50+ camera manufacturers including Hikvision, Dahua, XMEye/Xiongmai, Reolink, EZVIZ, Imou, Amcrest, Foscam, Annke, Lorex, Swann, Axis, Vivotek, Uniview, and many others. Also detects camera chip vendors (HiSilicon, Ingenic) that appear in generic/white-label cameras.

### Local-Only Network Management
Devices on your local-only subnet (192.168.2.x) work locally (RTSP streaming, ONVIF, NVR recording) but can't reach the internet.

- **Range rule.** UniFi Utopia reads your controller's firewall. A rule that drops the whole range from the internet (Internet Out, for example `192.168.2.0/24`) is shown on the Local Only page with its exceptions (accept rules above it, such as a NAS) and the devices it cuts off, and those devices count as contained. With no range rule, the page offers to create one; per-device traffic rules are the fallback.
- **Problem devices.** Cameras and cloud-tied devices that can reach the internet, risky firmware, phone-home traffic and devices that never moved to their reservation in the range are listed with their reasons.
- **Approve move.** In Action Mode, a device moves into the range only when you approve it. A DHCP device gets a reservation and is reconnected or restarted. A camera with its own static IP is changed on the camera (ONVIF, or XMEye's own protocol on port 34567) with your network's real mask and gateway, and stays static. The camera login is asked once and kept in Home Assistant's storage. A device already in the range is never moved.
- **Old and new IP.** Each move shows both on the page and in a notification, and fires `unifi_utopia_device_moved`. Recorders such as Blue Iris aren't changed: update them yourself. **Put back** restores the old address.

New addresses skip every reservation on the controller and every address in use. They're grouped by device category:

| Range | Category | Range | Category |
|-------|----------|-------|----------|
| .30-.50 | Cameras | .121-.130 | Streaming |
| .51-.70 | ESPHome | .131-.140 | Printers |
| .71-.90 | Smart Lights | .141-.150 | Gaming |
| .91-.100 | Smart Speakers | .151-.160 | Crypto |
| .101-.120 | IoT | .161-.170 | NAS |

### Per-Port Firewall Rules
Block specific ports on specific devices without fully isolating them. If a camera needs local RTSP access but you want to block its cloud relay ports, you can do exactly that.

### Security Recommendations
Generates prioritized, actionable security advice for every device based on vendor, category, open ports, and network placement. Includes CVE references for known-vulnerable vendors:

- **Hikvision** — CVE-2021-36260 (RCE), CVE-2017-7921 (auth bypass), CVE-2023-6895
- **Dahua** — CVE-2021-33044, CVE-2021-33045 (auth bypass)
- **XMEye/Xiongmai** — CVE-2018-10088 (buffer overflow RCE), primary Mirai botnet target

### Wi-Fi Coverage Survey (with PadSpan HA)
With [PadSpan HA](https://github.com/gbroeckling/padspanHA) on the same Home Assistant, UniFi Utopia measures how strongly your access points hear each part of the house, in everyday use and with no walk-round survey:

- **Phones** give a reading while they sit still for about a minute, where PadSpan has them.
- **Placed devices** (PadSpan's Bluetooth receivers, and the lights and devices placed on its plans) give one every few minutes. Where a device reports its own Wi-Fi signal (a Home Assistant signal sensor, or a WLED), both sides of the link are compared, so a weak transmitter is told apart from a bad spot.
- **The robot vacuum's** readings from PadSpan's room location runs are joined with what the access point heard from it, as a floor-level layer of their own.

PadSpan draws this as a coverage map in its **Wi-Fi coverage** tab, one map per band, with what is worth fixing first: devices that drop off or hold on to a far access point, PadSpan receivers on weak Wi-Fi, rooms where phones spend time on weak Wi-Fi, an access point that is down, two of yours on one 2.4 GHz channel, a strong neighbouring network on your channels.

**What it needs:** PadSpan HA 0.38.300 or later, with **PadSpan Pro** or PadSpan's **Wi-Fi coverage add-on** ([padspan.traks.ca](https://padspan.traks.ca)). UniFi Utopia asks PadSpan on every poll and every request, so a licence that is added or ends counts straight away. Without PadSpan or the licence, nothing is collected, no access point devices are added and the Wi-Fi tab doesn't appear; the rest of UniFi Utopia works the same either way. If a licence ends, the readings are kept and the access point devices stay (unavailable); both are back when the licence is.

**Where the data stays:** in Home Assistant only. Readings are kept for 30 days in `.storage/unifi_utopia.wifi_survey`, saved every 15 minutes and when Home Assistant stops. Nothing is written to your controller or to PadSpan.

**Raw log (off by default):** the option **Wi-Fi coverage: keep a raw log of each reading** (Settings → Devices & services → UniFi Utopia → Configure) also writes every reading, with where PadSpan had the device at the time (its name, Wi-Fi address, room and spot), to `unifi_utopia_wifi_survey/` in your config folder, one file a day. That is a minute-by-minute record of where your phones were, so it is only for looking into the readings yourself; the coverage map doesn't need it. Files older than 7 days are removed each day while the survey runs, and when Home Assistant starts. Version 0.4.2 kept this log without asking: its files are removed the same way once they are 7 days old, or you can delete the folder.

With the licence, each access point is also a Home Assistant device with **Online** and **Wi-Fi clients**, so it can be placed in PadSpan's Mapping like any other device (and Home Assistant can tell you when one goes down).

### Additional Features
- **Network Access Security dashboard** — overview of your network's security posture
- **Port reference guide** — explains what each camera phone-home port does
- **Persistent configuration** — device store, scan cache, and learned patterns survive restarts and reinstalls
- **Rich sensors** — connected clients, new devices, blocked count, wireless/wired breakdown
- **Binary sensor** — fires when unreviewed devices appear on the network
- **Six service calls** — trust, ignore, quarantine, block, unblock, reconnect

---

## Installation

### HACS (Recommended)

1. Open **HACS** in Home Assistant
2. Search for **UniFi Utopia** and install it
3. **Restart Home Assistant**

If it doesn't show up in the search yet, add it as a custom repository first: HACS → three-dot menu → **Custom repositories** → `https://github.com/gbroeckling/unifi-utopia`, category **Integration**.

### Manual

Copy `custom_components/unifi_utopia/` into your Home Assistant `config/custom_components/` directory and restart.

---

## Setup

1. Go to **Settings > Devices & Services > Add Integration**
2. Search for **UniFi Utopia**
3. Enter your UniFi controller details:
   - **Host** — IP of your UCG Max / UDM (e.g., `192.168.1.1`)
   - **Username** — a local admin account on the controller
   - **Password**
   - **Site** — usually `default`
   - **Verify SSL** — leave off for self-signed certificates (typical)
   - **Scan interval** — polling frequency in seconds (default: 60)
4. The integration tests the connection before saving. Once connected, the **UniFi Utopia** sidebar panel appears automatically.

---

## Using the Sidebar Panel

The sidebar panel is your primary interface. Click the shield icon in the Home Assistant sidebar to open it.

### Read-Only Mode (Default)
When you first open the panel, it is in read-only mode. You can:
- Browse all connected devices
- View device details (MAC, IP, vendor, hostname, category, open ports)
- See security recommendations and suspicious traffic scores
- Review ONVIF discovery results
- Check the Network Access Security dashboard

### Action Mode
Toggle **Action Mode** at the top of the panel to enable changes:
- Categorize devices manually
- Move devices into the local-only subnet (192.168.2.x), and put them back
- Block or quarantine devices
- Create per-port firewall rules
- Trust or ignore devices

Action Mode exists to prevent accidental changes. Browse freely in read-only mode; switch to Action Mode only when you need to make changes.

---

## Recommended Workflow

1. **Install and connect** — add the integration, point it at your UCG Max
2. **Review the dashboard** — open the sidebar panel and browse your devices
3. **Run port scans** — scan unknown devices to fingerprint them
4. **Check ONVIF** — let ONVIF discovery identify your cameras definitively
5. **Categorize** — manually categorize a few devices; the learning engine handles the rest
6. **Isolate cameras** — move cameras and risky IoT to 192.168.2.x (local-only, no internet)
7. **Monitor** — check the suspicious traffic analysis periodically for anomalies

---

## Network Setup

UniFi Utopia works best with a flat /22 network that uses IP-range-based firewall rules instead of VLANs. This gives you camera isolation with zero VLAN complexity.

**See [NETWORK_GUIDE.md](NETWORK_GUIDE.md) for the complete step-by-step network setup guide**, including:
- Why cheap cameras are dangerous
- How to configure the /22 subnet on your UCG Max
- DHCP and firewall rule setup
- The recommended camera isolation workflow

---

## Sensors

| Entity | Type | Description |
|--------|------|-------------|
| `sensor.unifi_utopia_connected_clients` | Sensor | Total connected clients |
| `sensor.unifi_utopia_new_devices` | Sensor | Unreviewed device count |
| `sensor.unifi_utopia_blocked_devices` | Sensor | Currently blocked on controller |
| `sensor.unifi_utopia_quarantined_devices` | Sensor | Quarantined in local store |
| `sensor.unifi_utopia_trusted_devices` | Sensor | Trusted device count |
| `sensor.unifi_utopia_wireless_clients` | Sensor | Wi-Fi clients |
| `sensor.unifi_utopia_wired_clients` | Sensor | Wired clients |
| `sensor.unifi_utopia_all_clients_detail` | Sensor | Total count with full client detail in attributes |
| `binary_sensor.unifi_utopia_devices_pending_review` | Binary | ON when unreviewed devices exist |
| `binary_sensor.<access point>_online` | Binary | Per access point, with Wi-Fi coverage ([see above](#wi-fi-coverage-survey-with-padspan-ha)): ON while the controller has it connected |
| `sensor.<access point>_wi_fi_clients` | Sensor | Per access point, with Wi-Fi coverage: its Wi-Fi clients, over all its radios |

## Services

| Service | Description |
|---------|-------------|
| `unifi_utopia.trust_device` | Mark as trusted; unblocks if blocked |
| `unifi_utopia.ignore_device` | Remove from review queue |
| `unifi_utopia.quarantine_device` | Mark quarantined and block on controller |
| `unifi_utopia.block_device` | Immediately block on controller |
| `unifi_utopia.unblock_device` | Remove block on controller |
| `unifi_utopia.reconnect_device` | Force client reconnect (kick) |
| `unifi_utopia.scan_device` | Port-scan one device and update its category |
| `unifi_utopia.run_quantify` | Deep-scan every device that's still unknown (takes a few minutes) |
| `unifi_utopia.onvif_discover` | Look for ONVIF cameras now (it also runs at startup and every 6 hours) |

The device services take a single parameter, `mac` (e.g. `"aa:bb:cc:dd:ee:ff"`). `run_quantify` and `onvif_discover` take none.

### New devices and cameras

Two options (Settings → Devices & services → UniFi Utopia → Configure) decide what happens when something shows up for the first time:

- **When a new camera shows up**: `notify` (default) tells you. `block_internet` cuts a camera that's new to the network off from the internet straight away with a per-device traffic rule; its IP doesn't change, so it keeps working on your network, and trusting it removes the block (some cameras need the internet once to finish setting up in their app). Devices that were already on the network, and trusted or ignored ones, are never blocked automatically. `off` does nothing.
- **When any other new device shows up**: `notify` (default) sends one notification listing them, `off` does nothing.

Devices already on the network when you install or update don't count as new. Every new device also fires `unifi_utopia_new_device` (`mac`, `ip`, `name`, `vendor`, `category`, `is_camera`).

### Device moved event

When an approved move is done, UniFi Utopia fires `unifi_utopia_device_moved` with `mac`, `name`, `old_ip` and `new_ip`, so an automation can tell you, or your recorder, the new address.

### Containment failed event

If a device on local-only (or quarantined, or blocked) shows traffic that UniFi let through, UniFi Utopia fires `unifi_utopia_containment_failed` with `mac`, `ip`, `name`, `allowed` (how many connections) and `destinations`, at most once a day per device.

### New camera event

When a device is seen as a camera for the first time, UniFi Utopia fires `unifi_utopia_new_camera` with `mac`, `ip`, `name`, `vendor`, `manufacturer`, `model`, `confidence` and `category_source`. Cameras already on the network when you install or update don't fire it. Example: get a notification and scan it.

```yaml
automation:
  - alias: New camera on the network
    trigger:
      - platform: event
        event_type: unifi_utopia_new_camera
    action:
      - service: notify.notify
        data:
          message: "New camera: {{ trigger.event.data.name or trigger.event.data.mac }} ({{ trigger.event.data.vendor }}) at {{ trigger.event.data.ip }}"
      - service: unifi_utopia.scan_device
        data:
          mac: "{{ trigger.event.data.mac }}"
```

---

## How It Works

```
UCG Max (UniFi OS)                Home Assistant
+------------------+  HTTPS/JSON  +------------------------+
|  /api/auth/login |<------------>|  unifi_api.py          |
|  /stat/sta       |              |  coordinator.py        |
|  /cmd/stamgr     |              |  device_store.py       |
|  /stat/device    |              |  device_categorizer.py |
|  /rest/firewallrule|            |  port_scanner.py       |
|  /rest/user      |              |  onvif_probe.py        |
|  /stat/stadpi    |              |  suspicious_traffic.py |
+------------------+              |  learning.py           |
                                  |  local_network.py      |
                                  |  recommendations.py    |
                                  |  panel.py (sidebar)    |
                                  +------------------------+
```

1. **Login** — authenticates to UniFi OS via `/api/auth/login`; session cookies and CSRF token stored
2. **Poll** — fetches all connected clients, DPI data, device info, and firewall rules
3. **Categorize** — every client is classified using the 10-level priority system
4. **Scan** — on-demand port scanning and ONVIF discovery fingerprint devices
5. **Analyze** — suspicious traffic heuristics score each device
6. **Recommend** — security engine generates advice based on vendor, ports, and placement
7. **Enforce** — block/unblock commands and firewall rules pushed back to the controller

---

## Requirements

- Home Assistant 2024.7.0 or later
- UniFi OS controller (UCG Max, UDM, UDM Pro, UDM SE, or similar)
- A local admin account on the controller
- Network access from Home Assistant to the controller over HTTPS

## Privacy and the opt-in usage report

UniFi Utopia talks to your controller and to devices on your LAN. It makes two other outside requests, and neither sends anything about your network:

- Once a day it downloads CISA's public [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) list from cisa.gov for the camera firmware check (a plain download; only the camera makers' entries are kept).
- If you have miners, it fetches coin prices from minerstat.com.

It sends nothing about you or your network anywhere unless you turn on the usage report.

### Help improve UniFi Utopia (opt-in)

I test against one network. Bugs that only show up on other controllers, other firmware or bigger networks never get seen unless someone shares that they happened. So there's an **opt-in, off-by-default** report: the **Help improve UniFi Utopia** card at the bottom of the panel's Overview. **Preview** shows the exact JSON before you turn anything on.

When it's on, UniFi Utopia POSTs a small JSON report (a few KB, hard cap 8 KB) to `unifiblocker.enerx.ca` at most once a day. This is the complete list of what's in it:

- `schema`, `version`, `ha_version`, `python`, the UTC `day`, and a random `install_id`
- `env`: the controller's UniFi Network version (major.minor only), whether it's reachable, the poll interval, the auto-scan count, whether SSL is verified, and whether the local-only subnet is the default one (not the subnet itself)
- `counts`: clients, wired clients, cameras, suspicious, new, trusted, quarantined, blocked and local-only devices, miners, scanned devices, manual categories and learned rules; clients per category (camera, iot, printer...); and devices matching each built-in vendor advisory (Hikvision, Dahua, XMEye/Xiongmai, EZVIZ, Imou, Reolink, Foscam)
- `usage`: how many times each tool was used since the last report (Quantify, port scan, ONVIF, trust, quarantine, local-only and so on) and which panel views were opened, from a fixed list
- `health`: polls, failed polls, average and slowest poll time; controller API errors as method, endpoint and status (for example `GET stat/event 404`, with any ids in the path replaced by `:id`); how many warnings and errors each UniFi Utopia module logged (module names only, never the message); and how often Home Assistant complained about our entities being slow to update or too big for the recorder

**Never**: MAC or IP addresses, hostnames, device names, vendor strings from your network, entity ids, your controller's address, site or login, or timestamps finer than the day. Before every send the integration walks every value and refuses the whole report if it finds a MAC, UUID, 32-hex, IP, email or entity-id shape, or any string over 64 characters. The server checks the same shapes again and doesn't store your IP address. Its code is in [`server/`](server/).

The install ID only exists so installs can be counted rather than pings. **New anonymous ID** replaces it. Turning the report on is an admin action, and counting starts the moment you turn it on, so nothing from before goes. Turn it off any time from the same card.

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
