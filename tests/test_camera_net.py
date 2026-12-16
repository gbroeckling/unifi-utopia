"""camera_net: ONVIF and XMEye DVRIP network settings, against fake cameras on 127.0.0.1."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import socket
import struct
import time
from datetime import datetime, timezone
from typing import Any
from xml.etree import ElementTree as ET

import aiohttp
import pytest
from aiohttp import web
from aiohttp.abc import AbstractResolver

from custom_components.unifi_utopia import camera_net
from custom_components.unifi_utopia.camera_net import (
    CameraNetError,
    LoginRefused,
    NetSettings,
    OnvifNet,
    dvrip_get_network,
    dvrip_set_network,
    ip_to_xm_hex,
    mask_to_prefix,
    prefix_to_mask,
    sofia_hash,
    with_host,
    xm_hex_to_ip,
)

USER = "admin"
PASSWORD = "right-pass"
WRONG = "wrong-pass"
REALM = "IP Camera"
PATH = "/onvif/device_service"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find(elem: ET.Element, name: str) -> ET.Element | None:
    return next((e for e in elem.iter() if _local(e.tag) == name), None)


def _texts(elem: ET.Element, name: str) -> list[str]:
    return [(e.text or "").strip() for e in elem.iter() if _local(e.tag) == name]


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


# ── fake ONVIF camera ────────────────────────────────────────────────────

STATIC_INTERFACES = """
<tds:NetworkInterfaces token="eth0">
  <tt:Enabled>true</tt:Enabled>
  <tt:Info><tt:Name>eth0</tt:Name><tt:HwAddress>00:12:31:aa:bb:cc</tt:HwAddress></tt:Info>
  <tt:IPv4><tt:Enabled>true</tt:Enabled><tt:Config>
    <tt:Manual><tt:Address>192.168.1.191</tt:Address><tt:PrefixLength>24</tt:PrefixLength></tt:Manual>
    <tt:DHCP>false</tt:DHCP>
  </tt:Config></tt:IPv4>
</tds:NetworkInterfaces>"""

# A disabled interface first, then one on DHCP: the enabled one is read, from FromDHCP.
DHCP_INTERFACES = """
<tds:NetworkInterfaces token="wlan0"><tt:Enabled>false</tt:Enabled></tds:NetworkInterfaces>
<tds:NetworkInterfaces token="eth1">
  <tt:Enabled>true</tt:Enabled>
  <tt:IPv4><tt:Enabled>true</tt:Enabled><tt:Config>
    <tt:Manual><tt:Address>192.168.1.10</tt:Address><tt:PrefixLength>24</tt:PrefixLength></tt:Manual>
    <tt:FromDHCP><tt:Address>192.168.3.216</tt:Address><tt:PrefixLength>22</tt:PrefixLength></tt:FromDHCP>
    <tt:DHCP>true</tt:DHCP>
  </tt:Config></tt:IPv4>
</tds:NetworkInterfaces>"""

STATIC_DNS = """<tds:DNSInformation><tt:FromDHCP>false</tt:FromDHCP>
  <tt:DNSManual><tt:Type>IPv4</tt:Type><tt:IPv4Address>192.168.1.1</tt:IPv4Address></tt:DNSManual>
  <tt:DNSManual><tt:Type>IPv4</tt:Type><tt:IPv4Address>8.8.8.8</tt:IPv4Address></tt:DNSManual>
</tds:DNSInformation>"""

DHCP_DNS = """<tds:DNSInformation><tt:FromDHCP>true</tt:FromDHCP>
  <tt:DNSFromDHCP><tt:Type>IPv4</tt:Type><tt:IPv4Address>192.168.1.1</tt:IPv4Address></tt:DNSFromDHCP>
  <tt:DNSManual><tt:Type>IPv4</tt:Type><tt:IPv4Address>9.9.9.9</tt:IPv4Address></tt:DNSManual>
</tds:DNSInformation>"""


def _envelope(body: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema" '
        'xmlns:ter="http://www.onvif.org/ver10/error">'
        f"<SOAP-ENV:Body>{body}</SOAP-ENV:Body></SOAP-ENV:Envelope>"
    )


def _fault(subcode: str, reason: str) -> str:
    return _envelope(
        "<SOAP-ENV:Fault><SOAP-ENV:Code><SOAP-ENV:Value>SOAP-ENV:Sender</SOAP-ENV:Value>"
        f"<SOAP-ENV:Subcode><SOAP-ENV:Value>{subcode}</SOAP-ENV:Value></SOAP-ENV:Subcode></SOAP-ENV:Code>"
        f'<SOAP-ENV:Reason><SOAP-ENV:Text xml:lang="en">{reason}</SOAP-ENV:Text></SOAP-ENV:Reason>'
        "</SOAP-ENV:Fault>"
    )


class FakeOnvif:
    """An ONVIF camera's device service. It checks WS-Security against its password and its own
    (possibly wrong) clock, or, with digest=True, wants HTTP Digest instead."""

    def __init__(self, *, password: str = PASSWORD, digest: bool = False, clock_skew: float = 0.0) -> None:
        self.password = password
        self.digest = digest
        self.clock_skew = clock_skew          # the camera's clock minus the real one, seconds
        self.reboot_needed: bool | None = None  # None: RebootNeeded left out of the answer
        self.gateway_refused_at: set[str] = set()  # hosts at which SetNetworkDefaultGateway faults
        self.fault_ops: dict[str, str] = {}   # operation -> reason of a non-login fault
        self.interfaces = STATIC_INTERFACES
        self.dns = STATIC_DNS
        self.calls: list[tuple[str, str]] = []  # (operation, host) for every request past the login check
        self.logins: list[bool] = []          # every login checked (WS-Security or Digest) and its result
        self.challenges = 0                   # 401 Digest challenges sent to requests without Digest
        self.created_off: list[float] = []    # each Created against the camera's clock, seconds
        self.sets: list[tuple[str, dict[str, Any]]] = []
        self.nonce = "4f3c2a1b"

    def now(self) -> float:
        return time.time() + self.clock_skew

    async def handle(self, request: web.Request) -> web.Response:
        root = ET.fromstring(await request.read())
        body = _find(root, "Body")[0]
        op = _local(body.tag)
        host = request.host.rsplit(":", 1)[0]
        if op != "GetSystemDateAndTime":
            if self.digest:
                ok = self._check_digest(request)
                if ok is None:
                    self.challenges += 1
                    return self._challenge()
                self.logins.append(ok)
                if not ok:
                    return self._challenge()
            else:
                ok = self._check_wsse(root)
                self.logins.append(ok)
                if not ok:
                    return self._xml(_fault("ter:NotAuthorized", "Sender not authorized"), 400)
        self.calls.append((op, host))
        if op in self.fault_ops:
            return self._xml(_fault("ter:InvalidArgVal", self.fault_ops[op]), 500)
        return getattr(self, f"op_{op}")(body, host)

    def _challenge(self) -> web.Response:
        header = f'Digest realm="{REALM}", qop="auth", nonce="{self.nonce}", opaque="5ccc", algorithm=MD5'
        return web.Response(status=401, headers={"WWW-Authenticate": header}, text="Unauthorized")

    def _check_digest(self, request: web.Request) -> bool | None:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Digest "):
            return None
        p = {m.group(1): m.group(2) if m.group(2) is not None else m.group(3)
             for m in re.finditer(r'([\w-]+)=(?:"([^"]*)"|([^\s,]*))', auth[7:])}
        ha1 = _md5(f"{p['username']}:{REALM}:{self.password}")
        ha2 = _md5(f"POST:{p['uri']}")
        want = _md5(f"{ha1}:{p['nonce']}:{p['nc']}:{p['cnonce']}:{p['qop']}:{ha2}")
        return (p["username"] == USER and p["nonce"] == self.nonce and p["uri"] == request.path_qs
                and p["qop"] == "auth" and p.get("opaque") == "5ccc" and p["response"] == want)

    def _check_wsse(self, root: ET.Element) -> bool:
        token = _find(root, "UsernameToken")
        if token is None:
            return False
        username, password = _find(token, "Username"), _find(token, "Password")
        nonce, created = _find(token, "Nonce").text, _find(token, "Created").text
        want = base64.b64encode(
            hashlib.sha1(base64.b64decode(nonce) + created.encode() + self.password.encode()).digest()
        ).decode()
        stamp = datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        off = stamp - self.now()
        self.created_off.append(off)
        return (username.text == USER and password.get("Type", "").endswith("#PasswordDigest")
                and password.text == want and abs(off) < 30)

    @staticmethod
    def _xml(text: str, status: int = 200) -> web.Response:
        return web.Response(status=status, body=text.encode(), content_type="application/soap+xml")

    def op_GetSystemDateAndTime(self, body, host):
        t = datetime.fromtimestamp(self.now(), timezone.utc)
        return self._xml(_envelope(
            "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>"
            "<tt:DateTimeType>Manual</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings>"
            f"<tt:UTCDateTime><tt:Time><tt:Hour>{t.hour}</tt:Hour><tt:Minute>{t.minute}</tt:Minute>"
            f"<tt:Second>{t.second}</tt:Second></tt:Time><tt:Date><tt:Year>{t.year}</tt:Year>"
            f"<tt:Month>{t.month}</tt:Month><tt:Day>{t.day}</tt:Day></tt:Date></tt:UTCDateTime>"
            "</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>"
        ))

    def op_GetNetworkInterfaces(self, body, host):
        return self._xml(_envelope(f"<tds:GetNetworkInterfacesResponse>{self.interfaces}"
                                   "</tds:GetNetworkInterfacesResponse>"))

    def op_GetNetworkDefaultGateway(self, body, host):
        return self._xml(_envelope(
            "<tds:GetNetworkDefaultGatewayResponse><tds:NetworkGateway>"
            "<tt:IPv6Address>fe80::1</tt:IPv6Address><tt:IPv4Address>192.168.1.1</tt:IPv4Address>"
            "</tds:NetworkGateway></tds:GetNetworkDefaultGatewayResponse>"
        ))

    def op_GetDNS(self, body, host):
        return self._xml(_envelope(f"<tds:GetDNSResponse>{self.dns}</tds:GetDNSResponse>"))

    def op_SetDNS(self, body, host):
        self.sets.append(("SetDNS", {"from_dhcp": _texts(body, "FromDHCP"), "dns": _texts(body, "IPv4Address")}))
        return self._xml(_envelope("<tds:SetDNSResponse/>"))

    def op_SetNetworkDefaultGateway(self, body, host):
        if host in self.gateway_refused_at:
            return self._xml(_fault("ter:InvalidArgVal", "Invalid gateway"), 500)
        self.sets.append(("SetNetworkDefaultGateway", {"gateway": _texts(body, "IPv4Address"), "host": host}))
        return self._xml(_envelope("<tds:SetNetworkDefaultGatewayResponse/>"))

    def op_SetNetworkInterfaces(self, body, host):
        self.sets.append(("SetNetworkInterfaces", {
            "token": _texts(body, "InterfaceToken"), "enabled": _texts(body, "Enabled"),
            "address": _texts(body, "Address"), "prefix": _texts(body, "PrefixLength"),
            "dhcp": _texts(body, "DHCP"),
        }))
        reboot = "" if self.reboot_needed is None else f"<tds:RebootNeeded>{str(self.reboot_needed).lower()}</tds:RebootNeeded>"
        return self._xml(_envelope(f"<tds:SetNetworkInterfacesResponse>{reboot}</tds:SetNetworkInterfacesResponse>"))

    def op_SystemReboot(self, body, host):
        self.sets.append(("SystemReboot", {}))
        return self._xml(_envelope("<tds:SystemRebootResponse><tds:Message>Rebooting</tds:Message>"
                                   "</tds:SystemRebootResponse>"))

    def ops(self) -> list[str]:
        return [op for op, _ in self.calls]


class LoopbackResolver(AbstractResolver):
    """Every name is 127.0.0.1, so a test camera can be 'localhost' before a move and 127.0.0.1 after."""

    async def resolve(self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET):
        return [{"hostname": host, "host": "127.0.0.1", "port": port, "family": socket.AF_INET,
                 "proto": 0, "flags": socket.AI_NUMERICHOST}]

    async def close(self) -> None:
        pass


async def _loopback_only(session, ctx, params) -> None:
    # A guard: nothing in these tests may reach past this machine.
    assert params.url.host in ("localhost", "127.0.0.1"), f"test tried to reach {params.url.host}"


@pytest.fixture
async def session():
    trace = aiohttp.TraceConfig()
    trace.on_request_start.append(_loopback_only)
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(resolver=LoopbackResolver()), trace_configs=[trace]
    ) as s:
        yield s


@pytest.fixture
async def onvif_server():
    runners = []

    async def start(camera: FakeOnvif) -> str:
        app = web.Application()
        app.router.add_post(PATH, camera.handle)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        runners.append(runner)
        port = runner.addresses[0][1]
        return f"http://localhost:{port}{PATH}"

    yield start
    for runner in runners:
        await runner.cleanup()


@pytest.fixture(autouse=True)
def no_gateway_pause(monkeypatch):
    monkeypatch.setattr(camera_net, "GATEWAY_RETRY_DELAY", 0)


# ── ONVIF ────────────────────────────────────────────────────────────────


async def test_get_network_static(session, onvif_server):
    camera = FakeOnvif()
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    settings = await net.get_network()
    assert settings == NetSettings(ip="192.168.1.191", prefix=24, gateway="192.168.1.1",
                                   dns=["192.168.1.1", "8.8.8.8"], dhcp=False, token="eth0")
    assert camera.ops() == ["GetSystemDateAndTime", "GetNetworkInterfaces", "GetNetworkDefaultGateway", "GetDNS"]


async def test_get_network_dhcp(session, onvif_server):
    camera = FakeOnvif()
    camera.interfaces, camera.dns = DHCP_INTERFACES, DHCP_DNS
    settings = await OnvifNet(session, await onvif_server(camera), USER, PASSWORD).get_network()
    assert settings == NetSettings(ip="192.168.3.216", prefix=22, gateway="192.168.1.1",
                                   dns=["192.168.1.1"], dhcp=True, token="eth1")


async def test_get_network_keeps_the_address_when_dns_faults(session, onvif_server):
    camera = FakeOnvif()
    camera.fault_ops["GetDNS"] = "Action not supported"
    settings = await OnvifNet(session, await onvif_server(camera), USER, PASSWORD).get_network()
    assert (settings.ip, settings.gateway, settings.dns) == ("192.168.1.191", "192.168.1.1", [])


async def test_set_network_sets_dns_and_gateway_before_the_interface(session, onvif_server):
    camera = FakeOnvif()
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    reboot = await net.set_network("192.168.2.78", 22, "192.168.1.1", ["192.168.1.1"])
    assert reboot is False
    # The token comes from GetNetworkInterfaces; the interface change is the very last call.
    assert camera.ops()[-3:] == ["SetDNS", "SetNetworkDefaultGateway", "SetNetworkInterfaces"]
    assert camera.sets == [
        ("SetDNS", {"from_dhcp": ["false"], "dns": ["192.168.1.1"]}),
        ("SetNetworkDefaultGateway", {"gateway": ["192.168.1.1"], "host": "localhost"}),
        ("SetNetworkInterfaces", {"token": ["eth0"], "enabled": ["true", "true"], "address": ["192.168.2.78"],
                                  "prefix": ["22"], "dhcp": ["false"]}),
    ]


async def test_set_network_skips_dns_when_none_is_given(session, onvif_server):
    camera = FakeOnvif()
    await OnvifNet(session, await onvif_server(camera), USER, PASSWORD).set_network("192.168.2.78", 22, "192.168.1.1", [])
    assert [name for name, _ in camera.sets] == ["SetNetworkDefaultGateway", "SetNetworkInterfaces"]


@pytest.mark.parametrize("answer", [True, False, None])
async def test_reboot_needed_is_passed_through(session, onvif_server, answer):
    camera = FakeOnvif()
    camera.reboot_needed = answer
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    assert await net.set_network("192.168.2.78", 22, "192.168.1.1", []) is bool(answer)
    assert await net.set_dhcp() is bool(answer)


async def test_refused_gateway_is_set_again_at_the_new_address(session, onvif_server):
    camera = FakeOnvif()
    camera.gateway_refused_at = {"localhost"}   # "outside the current subnet" until the move
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    assert await net.set_network("127.0.0.1", 22, "192.168.1.1", []) is False
    assert camera.calls[-3:] == [
        ("SetNetworkDefaultGateway", "localhost"),
        ("SetNetworkInterfaces", "localhost"),
        ("SetNetworkDefaultGateway", "127.0.0.1"),
    ]
    assert camera.sets[-1] == ("SetNetworkDefaultGateway", {"gateway": ["192.168.1.1"], "host": "127.0.0.1"})


async def test_refused_gateway_waits_for_the_reboot(session, onvif_server):
    camera = FakeOnvif()
    camera.gateway_refused_at = {"localhost"}
    camera.reboot_needed = True
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    assert await net.set_network("127.0.0.1", 22, "192.168.1.1", []) is True
    assert camera.calls[-1] == ("SetNetworkInterfaces", "localhost")
    assert all(host == "localhost" for _, host in camera.calls)


async def test_gateway_refused_at_both_addresses_says_the_address_changed(session, onvif_server):
    camera = FakeOnvif()
    camera.gateway_refused_at = {"localhost", "127.0.0.1"}
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    with pytest.raises(CameraNetError, match="address changed") as err:
        await net.set_network("127.0.0.1", 22, "192.168.1.1", [])
    assert not isinstance(err.value, LoginRefused)
    assert camera.ops().count("SetNetworkInterfaces") == 1


async def test_set_dhcp_and_reboot(session, onvif_server):
    camera = FakeOnvif()
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    await net.set_dhcp()
    await net.reboot()
    assert camera.sets == [
        ("SetNetworkInterfaces", {"token": ["eth0"], "enabled": ["true", "true"], "address": [],
                                  "prefix": [], "dhcp": ["true"]}),
        ("SystemReboot", {}),
    ]


async def test_wrong_password_is_one_login_and_never_again(session, onvif_server):
    camera = FakeOnvif()
    net = OnvifNet(session, await onvif_server(camera), USER, WRONG)
    with pytest.raises(LoginRefused) as err:
        await net.get_network()
    assert camera.logins == [False]
    assert WRONG not in str(err.value) and PASSWORD not in str(err.value)
    # Later calls on the same login don't reach the camera at all.
    with pytest.raises(LoginRefused):
        await net.set_network("192.168.2.78", 22, "192.168.1.1", [])
    with pytest.raises(LoginRefused):
        await net.reboot()
    assert camera.logins == [False]


async def test_other_faults_are_camera_errors(session, onvif_server):
    camera = FakeOnvif()
    camera.fault_ops["SetDNS"] = "Too many DNS servers"
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    with pytest.raises(CameraNetError, match="SetDNS: Too many DNS servers") as err:
        await net.set_network("192.168.2.78", 22, "192.168.1.1", ["192.168.1.1"])
    assert not isinstance(err.value, LoginRefused)
    assert "SetNetworkInterfaces" not in camera.ops()


async def test_created_follows_the_cameras_clock(session, onvif_server):
    # Two hours fast: a Created from our own clock would look like a wrong password.
    camera = FakeOnvif(clock_skew=7200)
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    await net.get_network()
    assert camera.logins == [True, True, True]
    assert all(abs(off) < 5 for off in camera.created_off)
    assert camera.ops().count("GetSystemDateAndTime") == 1


async def test_digest_fallback(session, onvif_server):
    camera = FakeOnvif(digest=True)
    net = OnvifNet(session, await onvif_server(camera), USER, PASSWORD)
    settings = await net.get_network()
    assert settings.ip == "192.168.1.191"
    await net.set_network("192.168.2.78", 22, "192.168.1.1", [])
    # One challenge; Digest is remembered and sent up front from then on.
    assert camera.challenges == 1
    assert camera.logins == [True] * 5
    assert camera.sets[-1][1]["address"] == ["192.168.2.78"]


async def test_digest_wrong_password_is_one_login(session, onvif_server):
    camera = FakeOnvif(digest=True)
    net = OnvifNet(session, await onvif_server(camera), USER, WRONG)
    with pytest.raises(LoginRefused):
        await net.get_network()
    with pytest.raises(LoginRefused):
        await net.get_network()
    assert camera.challenges == 1
    assert camera.logins == [False]


async def test_no_answer_is_a_camera_error(session):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    net = OnvifNet(session, f"http://127.0.0.1:{port}{PATH}", USER, PASSWORD)
    with pytest.raises(CameraNetError) as err:
        await net.get_network()
    assert not isinstance(err.value, LoginRefused)


# ── fake DVRIP camera ────────────────────────────────────────────────────

HEADER = struct.Struct("<BB2xII2xHI")

NET_COMMON = {
    "GateWay": "0x0101A8C0",    # 192.168.1.1
    "HostIP": "0xBF01A8C0",     # 192.168.1.191
    "HostName": "LocalHost",
    "HttpPort": 80,
    "MAC": "00:12:31:aa:bb:cc",
    "MaxBps": 0,
    "MonMode": "TCP",
    "SSLPort": 8443,
    "Submask": "0x00FFFFFF",    # 255.255.255.0
    "TCPMaxConn": 10,
    "TCPPort": 34567,
    "TransferPlan": "Quality",
    "UDPPort": 34568,
    "UseHSDownLoad": False,
}


def _sofia(pw: str) -> str:
    """The hash as the Dec 16 reference script computes it."""
    d = hashlib.md5(pw.encode()).digest()
    ch = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    return "".join(ch[(x + y) % 62] for x, y in zip(d[::2], d[1::2]))


class FakeDvrip:
    """An XMEye camera's DVRIP port."""

    SESSION = 0x2A

    def __init__(self, *, password: str = PASSWORD) -> None:
        self.password = password
        self.after_set = "answer"   # or "close", or "silent"
        self.set_ret = 100
        self.net = dict(NET_COMMON)
        self.logins = 0
        self.messages: list[tuple[int, int, int]] = []   # (message id, session id, sequence)
        self.sets: list[dict[str, Any]] = []
        self.port = 0

    async def start(self) -> asyncio.Server:
        server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = server.sockets[0].getsockname()[1]
        return server

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        def reply(msg: int, obj: dict) -> None:
            data = json.dumps(obj).encode() + b"\x0a\x00"
            writer.write(HEADER.pack(0xFF, 1, self.SESSION, 0, msg, len(data)) + data)

        try:
            while True:
                magic, _, session, seq, msg, length = HEADER.unpack(await reader.readexactly(HEADER.size))
                body = await reader.readexactly(length)
                assert magic == 0xFF and body.endswith(b"\x0a\x00")
                req = json.loads(body[:-2])
                self.messages.append((msg, session, seq))
                sid = f"0x{self.SESSION:08X}"
                if msg == 1000:
                    self.logins += 1
                    ok = req["UserName"] == USER and req["PassWord"] == _sofia(self.password)
                    reply(1001, {"AliveInterval": 20, "Ret": 100, "SessionID": sid} if ok
                          else {"Ret": 203, "SessionID": "0x00000000"})
                elif msg == 1042:
                    reply(1043, {"Name": req["Name"], req["Name"]: self.net, "Ret": 100, "SessionID": sid})
                elif msg == 1040:
                    self.sets.append(req["NetWork.NetCommon"])
                    if self.after_set == "close":
                        return
                    if self.after_set == "silent":
                        await reader.read()   # say nothing until the client goes
                        return
                    if self.set_ret == 100:
                        self.net = req["NetWork.NetCommon"]
                    reply(1041, {"Name": req["Name"], "Ret": self.set_ret, "SessionID": sid})
                await writer.drain()
        except asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()


@pytest.fixture
async def dvrip_server():
    servers = []

    async def start(camera: FakeDvrip) -> FakeDvrip:
        servers.append(await camera.start())
        return camera

    yield start
    for server in servers:
        server.close()
        await server.wait_closed()


# ── DVRIP ────────────────────────────────────────────────────────────────


async def test_dvrip_get_network(dvrip_server):
    camera = await dvrip_server(FakeDvrip())
    settings = await dvrip_get_network("127.0.0.1", USER, PASSWORD, port=camera.port)
    assert settings == NetSettings(ip="192.168.1.191", prefix=24, gateway="192.168.1.1")
    # The session id from the login goes in every later header; the sequence counts up.
    assert camera.messages == [(1000, 0, 0), (1042, 0x2A, 1)]


async def test_dvrip_set_changes_only_address_mask_and_gateway(dvrip_server):
    camera = await dvrip_server(FakeDvrip())
    await dvrip_set_network("127.0.0.1", USER, PASSWORD, port=camera.port,
                            ip="192.168.2.78", prefix=22, gateway="192.168.1.1")
    assert camera.sets == [{**NET_COMMON, "HostIP": "0x4E02A8C0", "Submask": "0x00FCFFFF", "GateWay": "0x0101A8C0"}]
    assert list(camera.sets[0]) == list(NET_COMMON)   # same keys, same order
    assert [m for m, _, _ in camera.messages] == [1000, 1042, 1040]
    assert camera.logins == 1


async def test_dvrip_empty_gateway_keeps_the_cameras(dvrip_server):
    camera = await dvrip_server(FakeDvrip())
    camera.net["GateWay"] = "0x0102A8C0"   # 192.168.2.1, as ONVIF left it on Dec 16
    await dvrip_set_network("127.0.0.1", USER, PASSWORD, port=camera.port, ip="192.168.2.78", prefix=22, gateway="")
    assert camera.sets[0]["GateWay"] == "0x0102A8C0"


@pytest.mark.parametrize("call", ["get", "set"])
async def test_dvrip_wrong_password_is_one_login(dvrip_server, call):
    camera = await dvrip_server(FakeDvrip())
    with pytest.raises(LoginRefused, match="Ret 203") as err:
        if call == "get":
            await dvrip_get_network("127.0.0.1", USER, WRONG, port=camera.port)
        else:
            await dvrip_set_network("127.0.0.1", USER, WRONG, port=camera.port,
                                    ip="192.168.2.78", prefix=22, gateway="192.168.1.1")
    assert camera.logins == 1
    assert [m for m, _, _ in camera.messages] == [1000]
    assert WRONG not in str(err.value) and _sofia(WRONG) not in str(err.value)


@pytest.mark.parametrize("after_set", ["close", "silent"])
async def test_dvrip_dropped_after_the_set_counts_as_sent(dvrip_server, after_set):
    camera = await dvrip_server(FakeDvrip())
    camera.after_set = after_set
    await dvrip_set_network("127.0.0.1", USER, PASSWORD, port=camera.port, timeout=0.5,
                            ip="192.168.2.78", prefix=22, gateway="192.168.1.1")
    assert camera.sets[0]["HostIP"] == "0x4E02A8C0"


async def test_dvrip_set_refused(dvrip_server):
    camera = await dvrip_server(FakeDvrip())
    camera.set_ret = 107
    with pytest.raises(CameraNetError, match="Ret 107") as err:
        await dvrip_set_network("127.0.0.1", USER, PASSWORD, port=camera.port,
                                ip="192.168.2.78", prefix=22, gateway="192.168.1.1")
    assert not isinstance(err.value, LoginRefused)


async def test_dvrip_no_answer(dvrip_server):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(CameraNetError) as err:
        await dvrip_get_network("127.0.0.1", USER, PASSWORD, port=port, timeout=1)
    assert not isinstance(err.value, LoginRefused)


async def test_dvrip_bad_input_fails_before_connecting(dvrip_server):
    camera = await dvrip_server(FakeDvrip())
    with pytest.raises(ValueError):
        await dvrip_set_network("127.0.0.1", USER, PASSWORD, port=camera.port, ip="192.168.2", prefix=22, gateway="")
    with pytest.raises(ValueError):
        await dvrip_set_network("127.0.0.1", USER, PASSWORD, port=camera.port, ip="192.168.2.78", prefix=33, gateway="")
    assert camera.messages == []


# ── helpers ──────────────────────────────────────────────────────────────


def test_sofia_hash():
    assert sofia_hash("") == "tlJwpbo6"     # XMEye's empty-password hash
    assert sofia_hash(PASSWORD) == _sofia(PASSWORD)
    assert len(sofia_hash("admin")) == 8


def test_xm_hex():
    assert ip_to_xm_hex("192.168.2.78") == "0x4E02A8C0"
    assert xm_hex_to_ip("0x4E02A8C0") == "192.168.2.78"
    assert xm_hex_to_ip("0x4e02a8c0") == "192.168.2.78"
    assert ip_to_xm_hex("255.255.252.0") == "0x00FCFFFF"
    assert xm_hex_to_ip(ip_to_xm_hex("10.0.0.1")) == "10.0.0.1"
    with pytest.raises(ValueError):
        xm_hex_to_ip("0x1FFFFFFFF")
    with pytest.raises(ValueError):
        ip_to_xm_hex("192.168.2")


def test_masks():
    assert prefix_to_mask(22) == "255.255.252.0"
    assert prefix_to_mask(24) == "255.255.255.0"
    assert prefix_to_mask(0) == "0.0.0.0"
    assert prefix_to_mask(32) == "255.255.255.255"
    assert [mask_to_prefix(prefix_to_mask(p)) for p in range(33)] == list(range(33))
    for bad in ("255.0.255.0", "0.0.0.255", "255.255.252"):
        with pytest.raises(ValueError):
            mask_to_prefix(bad)
    with pytest.raises(ValueError):
        prefix_to_mask(33)


def test_with_host():
    url = "http://192.168.1.191:8899/onvif/device_service"
    assert with_host(url, "192.168.2.78") == "http://192.168.2.78:8899/onvif/device_service"
    assert with_host("https://cam.local/onvif/device_service?x=1", "10.0.0.5") == "https://10.0.0.5/onvif/device_service?x=1"
    assert with_host("http://u@192.168.1.191:80/a", "192.168.2.78") == "http://u@192.168.2.78:80/a"
    assert with_host("http://192.168.1.191:8899/a", "fe80::1") == "http://[fe80::1]:8899/a"
