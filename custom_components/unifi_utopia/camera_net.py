"""Read and change an IP camera's own network settings.

Two ways in: ONVIF's device service (any maker) and XMEye's DVRIP protocol on
TCP 34567. Utopia uses them to move a camera that has its own static IP into
another part of the LAN, and to put it back.

XMEye cameras can take a new address over ONVIF yet ignore the prefix length,
so DVRIP is there to set the mask and gateway. These cameras lock you out after
a few bad logins: a refused login raises LoginRefused and is never retried.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import ipaddress
import json
import logging
import os
import re
import struct
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

import aiohttp

_LOGGER = logging.getLogger(__name__)

SOAP_NS = "http://www.w3.org/2003/05/soap-envelope"
TDS_NS = "http://www.onvif.org/ver10/device/wsdl"
TT_NS = "http://www.onvif.org/ver10/schema"
WSSE_NS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU_NS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
PASSWORD_DIGEST = ("http://docs.oasis-open.org/wss/2004/01/"
                   "oasis-200401-wss-username-token-profile-1.0#PasswordDigest")
NONCE_BASE64 = ("http://docs.oasis-open.org/wss/2004/01/"
                "oasis-200401-wss-soap-message-security-1.0#Base64Binary")
SOAP_CONTENT_TYPE = "application/soap+xml; charset=utf-8"
ONVIF_TIMEOUT = 10  # seconds per request
GATEWAY_RETRY_DELAY = 3.0  # seconds before setting the gateway again at the new address

DVRIP_PORT = 34567
DVRIP_HEADER = struct.Struct("<BB2xII2xHI")  # 0xFF, version, session id, sequence, message id, length
DVRIP_LOGIN = 1000
DVRIP_SET_CONFIG = 1040
DVRIP_GET_CONFIG = 1042
DVRIP_OK = 100
# 603: saved, takes effect after a restart (XMEye firmware answers this for some settings).
DVRIP_SAVED = {DVRIP_OK, 603}
DVRIP_MAX_BODY = 1 << 20
NET_COMMON = "NetWork.NetCommon"

_SOFIA_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

# SOAP faults that mean the login itself was refused (ONVIF's and WS-Security's own codes).
_AUTH_FAULT = re.compile(r"not ?authori[sz]ed|failedauthentication|invalidsecurity", re.I)
_DIGEST_PARAM = re.compile(r'([\w-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]*))')
_DIGEST_HASHES = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}


@dataclass
class NetSettings:
    """A camera's network settings, as it reports them."""

    ip: str
    prefix: int
    gateway: str = ""
    dns: list[str] = field(default_factory=list)
    dhcp: bool | None = None     # None = the camera didn't say
    token: str = ""              # ONVIF NetworkInterface token, e.g. "eth0"


class CameraNetError(Exception):
    """No answer, an unusable answer, or a SOAP fault other than a refused login."""


class LoginRefused(CameraNetError):
    """The camera refused the login. Never retry with the same login: cameras lock out."""


class _SoapFault(CameraNetError):
    """The camera answered with a SOAP fault that isn't about the login."""


# ── helpers ──────────────────────────────────────────────────────────────


def sofia_hash(password: str) -> str:
    """XMEye's 8-character password hash: MD5, byte pairs folded into 62 characters."""
    digest = hashlib.md5(password.encode()).digest()
    return "".join(_SOFIA_CHARS[(a + b) % 62] for a, b in zip(digest[::2], digest[1::2]))


def ip_to_xm_hex(ip: str) -> str:
    """'192.168.2.78' -> '0x4E02A8C0' (XMEye keeps addresses as little-endian hex)."""
    return "0x%08X" % struct.unpack("<I", ipaddress.IPv4Address(ip.strip()).packed)[0]


def xm_hex_to_ip(h: str) -> str:
    """'0x4E02A8C0' -> '192.168.2.78'."""
    value = int(h, 16)
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"not a 32-bit address: {h!r}")
    return str(ipaddress.IPv4Address(struct.pack("<I", value)))


def prefix_to_mask(prefix: int) -> str:
    """22 -> '255.255.252.0'."""
    if not 0 <= prefix <= 32:
        raise ValueError(f"prefix out of range: {prefix!r}")
    return str(ipaddress.IPv4Address((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF))


def mask_to_prefix(mask: str) -> int:
    """'255.255.252.0' -> 22. A mask with gaps in it is a ValueError."""
    hosts = ~int(ipaddress.IPv4Address(mask.strip())) & 0xFFFFFFFF
    if hosts & (hosts + 1):
        raise ValueError(f"not a subnet mask: {mask!r}")
    return 32 - hosts.bit_length()


def with_host(url: str, host: str) -> str:
    """The same URL with another host; scheme, user info, port, path and query kept."""
    parts = urlsplit(url)
    netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if parts.port is not None:
        netloc = f"{netloc}:{parts.port}"
    userinfo, at, _ = parts.netloc.rpartition("@")
    if at:
        netloc = f"{userinfo}@{netloc}"
    return urlunsplit(parts._replace(netloc=netloc))


def _ipv4(value: str, what: str) -> str:
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except (AttributeError, ValueError):
        raise ValueError(f"{what} is not an IPv4 address: {value!r}") from None


def _prefix(prefix: int) -> int:
    if isinstance(prefix, bool) or not isinstance(prefix, int) or not 0 <= prefix <= 32:
        raise ValueError(f"prefix out of range: {prefix!r}")
    return prefix


# ── ONVIF ────────────────────────────────────────────────────────────────


class OnvifNet:
    """A camera's network settings through its ONVIF device service.

    url is the device service, e.g. "http://192.168.1.191:8899/onvif/device_service".
    Once the camera refuses the login, every later call raises LoginRefused without
    contacting it.
    """

    def __init__(self, session: aiohttp.ClientSession, url: str, username: str, password: str) -> None:
        self._session = session
        self.url = url
        self._username = username
        self._password = password
        self._offset: float | None = None   # camera's UTC clock minus ours, seconds
        self._digest: _Digest | None = None  # set once the camera asks for HTTP Digest
        self._refused = False
        self._token = ""

    async def get_network(self) -> NetSettings:
        """The first enabled interface's address and DHCP flag, the default gateway and DNS.

        A camera that faults on the gateway or DNS read still gives its address; those stay empty.
        """
        settings = _parse_interfaces(await self._call("GetNetworkInterfaces"))
        self._token = settings.token
        try:
            settings.gateway = _parse_gateway(await self._call("GetNetworkDefaultGateway"))
        except LoginRefused:
            raise
        except CameraNetError as err:
            _LOGGER.debug("ONVIF gateway read failed: %s", err)
        try:
            settings.dns = _parse_dns(await self._call("GetDNS"))
        except LoginRefused:
            raise
        except CameraNetError as err:
            _LOGGER.debug("ONVIF DNS read failed: %s", err)
        return settings

    async def set_network(self, ip: str, prefix: int, gateway: str, dns: list[str]) -> bool:
        """Give the camera a static address. Returns RebootNeeded (False if the camera didn't say).

        DNS and the gateway are set first and the interface LAST, since that can move the camera
        away. If the camera refuses the gateway (some reject one outside their current subnet), it's
        set once more at the new address after the interface change, unless a reboot is needed.
        An empty gateway or DNS list leaves that setting as it is.
        """
        ip = _ipv4(ip, "ip")
        prefix = _prefix(prefix)
        gateway = _ipv4(gateway, "gateway") if gateway else ""
        dns = [_ipv4(d, "dns") for d in dns]
        token = await self._interface_token()

        if dns:
            manual = "".join(
                f"<tds:DNSManual><tt:Type>IPv4</tt:Type><tt:IPv4Address>{d}</tt:IPv4Address></tds:DNSManual>"
                for d in dns
            )
            await self._call("SetDNS", f"<tds:FromDHCP>false</tds:FromDHCP>{manual}")

        gateway_xml = f"<tds:IPv4Address>{gateway}</tds:IPv4Address>"
        gateway_refused = False
        if gateway:
            try:
                await self._call("SetNetworkDefaultGateway", gateway_xml)
            except _SoapFault as err:
                gateway_refused = True
                _LOGGER.debug("ONVIF gateway refused before the address change: %s", err)

        reboot = _reboot_needed(await self._call("SetNetworkInterfaces", _interface_xml(token, ip, prefix)))

        if gateway_refused and not reboot:
            await asyncio.sleep(GATEWAY_RETRY_DELAY)
            try:
                await self._call("SetNetworkDefaultGateway", gateway_xml, url=with_host(self.url, ip))
            except LoginRefused:
                raise
            except CameraNetError as err:
                raise CameraNetError(f"address changed, but the gateway was refused at the new address: {err}") from err
        return reboot

    async def set_dhcp(self) -> bool:
        """Switch the interface to DHCP. Returns RebootNeeded (False if the camera didn't say)."""
        token = await self._interface_token()
        return _reboot_needed(await self._call("SetNetworkInterfaces", _interface_xml(token)))

    async def reboot(self) -> None:
        """SystemReboot."""
        await self._call("SystemReboot")

    async def _interface_token(self) -> str:
        if not self._token:
            await self.get_network()
        if not self._token:
            raise CameraNetError("GetNetworkInterfaces: the camera gave no interface token")
        return self._token

    async def _call(self, op: str, content: str = "", *, url: str | None = None) -> ET.Element:
        """One authenticated device service call; returns the response element in the SOAP Body."""
        if self._refused:
            raise LoginRefused("the camera already refused this login; not trying again")
        if self._offset is None:
            await self._sync_clock()
        status, data = await self._exchange(op, url or self.url, _op(op, content), wsse=True)
        root = _xml(data)
        fault = _soap_fault(root)
        if fault is not None:
            codes, reason = (self._scrub(part) for part in fault)
            if _AUTH_FAULT.search(f"{codes} {reason}"):
                raise self._refuse(f"{op}: login refused ({reason or codes})")
            raise _SoapFault(f"{op}: {reason or codes or 'SOAP fault'}")
        if status == 401:
            raise self._refuse(f"{op}: login refused (HTTP 401)")
        if status != 200:
            raise CameraNetError(f"{op}: HTTP {status}")
        body = _child(root, "Body")
        if body is None or len(body) == 0:
            raise CameraNetError(f"{op}: unusable answer")
        return body[0]

    async def _sync_clock(self) -> None:
        """Measure the camera's UTC clock against ours. Cheap cameras keep the wrong time,
        and a skewed WS-Security Created looks like a wrong password."""
        status, data = await self._exchange(
            "GetSystemDateAndTime", self.url, _op("GetSystemDateAndTime"), wsse=False
        )
        root = _xml(data) if status == 200 else None
        utc = next((e for e in root.iter() if _local(e.tag) == "UTCDateTime"), None) if root is not None else None
        offset = 0.0
        if utc is not None:
            try:
                camera = datetime(
                    int(_text(utc, "Date", "Year")), int(_text(utc, "Date", "Month")),
                    int(_text(utc, "Date", "Day")), int(_text(utc, "Time", "Hour")),
                    int(_text(utc, "Time", "Minute")), int(_text(utc, "Time", "Second")),
                    tzinfo=timezone.utc,
                )
                offset = camera.timestamp() - time.time()
            except ValueError:
                pass
        self._offset = offset
        _LOGGER.debug("ONVIF camera clock is %+.0f s from ours", offset)

    async def _exchange(self, op: str, url: str, body: str, *, wsse: bool) -> tuple[int, bytes]:
        """POST one SOAP call. A 401 that asks for HTTP Digest is answered once with Digest:
        that's another scheme, not a second guess at the password."""
        for attempt in range(2):
            headers = {"Content-Type": SOAP_CONTENT_TYPE}
            digest = self._digest
            if digest is not None:
                headers["Authorization"] = digest.authorization("POST", url, self._username, self._password)
            envelope = _envelope(body, self._security() if wsse else "")
            status, www_auth, data = await self._post(url, envelope, headers)
            _LOGGER.debug("ONVIF %s at %s: HTTP %s", op, urlsplit(url).hostname, status)
            if status != 401 or attempt:
                break
            challenge = _Digest.parse(www_auth)
            if challenge is None:
                break
            if digest is not None and not challenge.stale:
                break  # Digest itself was refused
            if digest is None and wsse and _soap_fault(_xml(data)) is not None:
                break  # the camera judged the WS-Security login: don't guess again
            self._digest = challenge
        if status == 401 and digest is not None:
            raise self._refuse(f"{op}: login refused (HTTP Digest)")
        return status, data

    async def _post(self, url: str, envelope: str, headers: dict[str, str]) -> tuple[int, list[str], bytes]:
        try:
            async with self._session.post(
                url, data=envelope.encode(), headers=headers, ssl=False, allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=ONVIF_TIMEOUT),
            ) as resp:
                return resp.status, resp.headers.getall("WWW-Authenticate", []), await resp.read()
        except (aiohttp.ClientError, TimeoutError) as err:
            raise CameraNetError(f"no answer from the camera ({type(err).__name__})") from None

    def _security(self) -> str:
        """A WS-Security UsernameToken with a password digest, Created on the camera's clock."""
        nonce = os.urandom(16)
        created = datetime.fromtimestamp(time.time() + (self._offset or 0.0), timezone.utc)
        stamp = created.strftime("%Y-%m-%dT%H:%M:%SZ")
        digest = hashlib.sha1(nonce + stamp.encode() + self._password.encode()).digest()
        return (
            f'<wsse:Security xmlns:wsse="{WSSE_NS}" xmlns:wsu="{WSU_NS}"><wsse:UsernameToken>'
            f"<wsse:Username>{escape(self._username)}</wsse:Username>"
            f'<wsse:Password Type="{PASSWORD_DIGEST}">{base64.b64encode(digest).decode()}</wsse:Password>'
            f'<wsse:Nonce EncodingType="{NONCE_BASE64}">{base64.b64encode(nonce).decode()}</wsse:Nonce>'
            f"<wsu:Created>{stamp}</wsu:Created>"
            "</wsse:UsernameToken></wsse:Security>"
        )

    def _refuse(self, message: str) -> LoginRefused:
        self._refused = True
        return LoginRefused(message)

    def _scrub(self, text: str) -> str:
        return text.replace(self._password, "***") if self._password else text


class _Digest:
    """An HTTP Digest challenge (RFC 2617) and the Authorization headers that answer it."""

    def __init__(self, params: dict[str, str]) -> None:
        self.realm = params.get("realm", "")
        self.nonce = params["nonce"]
        self.opaque = params.get("opaque")
        self.algorithm = params.get("algorithm", "MD5")
        self.qop = "auth" if "qop" in params else None
        self.stale = params.get("stale", "").lower() == "true"
        self._count = 0

    @classmethod
    def parse(cls, headers: list[str]) -> _Digest | None:
        """The first Digest challenge we can answer, or None."""
        for header in headers:
            scheme, _, rest = header.strip().partition(" ")
            if scheme.lower() != "digest":
                continue
            params = {
                m.group(1).lower(): m.group(2) if m.group(2) is not None else m.group(3)
                for m in _DIGEST_PARAM.finditer(rest)
            }
            qops = {q.strip().lower() for q in params.get("qop", "").split(",") if q.strip()}
            algorithm = params.get("algorithm", "MD5").upper().removesuffix("-SESS")
            if "nonce" not in params or algorithm not in _DIGEST_HASHES or (qops and "auth" not in qops):
                continue
            return cls(params)
        return None

    def authorization(self, method: str, url: str, username: str, password: str) -> str:
        algorithm = self.algorithm.upper()
        hash_fn = _DIGEST_HASHES[algorithm.removesuffix("-SESS")]

        def h(text: str) -> str:
            return hash_fn(text.encode()).hexdigest()

        parts = urlsplit(url)
        uri = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        self._count += 1
        nc = f"{self._count:08x}"
        cnonce = os.urandom(8).hex()
        ha1 = h(f"{username}:{self.realm}:{password}")
        if algorithm.endswith("-SESS"):
            ha1 = h(f"{ha1}:{self.nonce}:{cnonce}")
        ha2 = h(f"{method}:{uri}")
        if self.qop:
            response = h(f"{ha1}:{self.nonce}:{nc}:{cnonce}:{self.qop}:{ha2}")
        else:
            response = h(f"{ha1}:{self.nonce}:{ha2}")
        user = username.replace("\\", "\\\\").replace('"', '\\"')
        fields = [
            f'username="{user}"', f'realm="{self.realm}"', f'nonce="{self.nonce}"', f'uri="{uri}"',
            f'response="{response}"', f"algorithm={self.algorithm}",
        ]
        if self.opaque is not None:
            fields.append(f'opaque="{self.opaque}"')
        if self.qop:
            fields += [f"qop={self.qop}", f"nc={nc}", f'cnonce="{cnonce}"']
        return "Digest " + ", ".join(fields)


def _envelope(body: str, header: str = "") -> str:
    head = f"<s:Header>{header}</s:Header>" if header else ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<s:Envelope xmlns:s="{SOAP_NS}" xmlns:tds="{TDS_NS}" xmlns:tt="{TT_NS}">'
        f"{head}<s:Body>{body}</s:Body></s:Envelope>"
    )


def _op(op: str, content: str = "") -> str:
    return f"<tds:{op}>{content}</tds:{op}>" if content else f"<tds:{op}/>"


def _interface_xml(token: str, ip: str = "", prefix: int = 0) -> str:
    """SetNetworkInterfaces content: a static address, or DHCP when no ip is given."""
    if ip:
        ipv4 = (f"<tt:Manual><tt:Address>{ip}</tt:Address><tt:PrefixLength>{prefix}</tt:PrefixLength>"
                "</tt:Manual><tt:DHCP>false</tt:DHCP>")
    else:
        ipv4 = "<tt:DHCP>true</tt:DHCP>"
    return (
        f"<tds:InterfaceToken>{escape(token)}</tds:InterfaceToken>"
        "<tds:NetworkInterface><tt:Enabled>true</tt:Enabled>"
        f"<tt:IPv4><tt:Enabled>true</tt:Enabled>{ipv4}</tt:IPv4>"
        "</tds:NetworkInterface>"
    )


# Answers are read by local names: cameras vary in prefixes and namespaces.


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml(data: bytes) -> ET.Element | None:
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        return None


def _child(elem: ET.Element | None, *names: str) -> ET.Element | None:
    for name in names:
        if elem is None:
            return None
        elem = next((c for c in elem if _local(c.tag) == name), None)
    return elem


def _children(elem: ET.Element | None, name: str) -> list[ET.Element]:
    return [c for c in elem if _local(c.tag) == name] if elem is not None else []


def _text(elem: ET.Element | None, *names: str) -> str:
    found = _child(elem, *names)
    return (found.text or "").strip() if found is not None else ""


def _bool(text: str) -> bool | None:
    return {"true": True, "1": True, "false": False, "0": False}.get(text.strip().lower())


def _soap_fault(root: ET.Element | None) -> tuple[str, str] | None:
    """(codes, reason) of a SOAP 1.2 or 1.1 fault, or None."""
    fault = next((e for e in root.iter() if _local(e.tag) == "Fault"), None) if root is not None else None
    if fault is None:
        return None
    codes = " ".join((e.text or "").strip() for e in fault.iter() if _local(e.tag) in ("Value", "faultcode"))
    reason = next(
        (" ".join(e.text.split()) for e in fault.iter()
         if _local(e.tag) in ("Text", "faultstring") and (e.text or "").strip()),
        "",
    )
    return codes.strip(), reason[:160]


def _parse_interfaces(resp: ET.Element) -> NetSettings:
    interfaces = _children(resp, "NetworkInterfaces")
    chosen = next((i for i in interfaces if _bool(_text(i, "Enabled")) is True), None)
    chosen = chosen if chosen is not None else next(iter(interfaces), None)
    if chosen is None:
        raise CameraNetError("GetNetworkInterfaces: no interface in the answer")
    config = _child(chosen, "IPv4", "Config")
    dhcp = _bool(_text(config, "DHCP"))
    ip, prefix = "", 0
    for source in ("FromDHCP", "Manual") if dhcp else ("Manual", "FromDHCP"):
        entry = next((e for e in _children(config, source) if _text(e, "Address")), None)
        if entry is not None:
            ip = _text(entry, "Address")
            with contextlib.suppress(ValueError):
                prefix = int(_text(entry, "PrefixLength"))
            break
    return NetSettings(ip=ip, prefix=prefix, dhcp=dhcp, token=chosen.get("token", ""))


def _parse_gateway(resp: ET.Element) -> str:
    return next(((e.text or "").strip() for e in resp.iter() if _local(e.tag) == "IPv4Address" and e.text), "")


def _parse_dns(resp: ET.Element) -> list[str]:
    info = _child(resp, "DNSInformation")
    source = "DNSFromDHCP" if _bool(_text(info, "FromDHCP")) else "DNSManual"
    return [_text(e, "IPv4Address") for e in _children(info, source) if _text(e, "IPv4Address")]


def _reboot_needed(resp: ET.Element) -> bool:
    return _bool(_text(resp, "RebootNeeded")) is True


# ── XMEye DVRIP ──────────────────────────────────────────────────────────


class _Dvrip:
    """One DVRIP connection: JSON messages behind a 20-byte header, ending in \\x0a\\x00."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> None:
        self._reader = reader
        self._writer = writer
        self._timeout = timeout
        self._session = 0
        self._seq = 0
        self.sid = "0x00000000"

    async def send(self, msg: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode() + b"\x0a\x00"
        self._writer.write(DVRIP_HEADER.pack(0xFF, 0, self._session, self._seq, msg, len(data)) + data)
        self._seq += 1
        async with asyncio.timeout(self._timeout):
            await self._writer.drain()

    async def receive(self) -> dict[str, Any]:
        async with asyncio.timeout(self._timeout):
            head = await self._reader.readexactly(DVRIP_HEADER.size)
            magic, _, _, _, _, length = DVRIP_HEADER.unpack(head)
            if magic != 0xFF or length > DVRIP_MAX_BODY:
                raise CameraNetError("not a DVRIP answer")
            body = await self._reader.readexactly(length)
        try:
            answer = json.loads(body.rstrip(b"\x00\r\n ").decode("utf-8", "replace") or "{}")
        except ValueError:
            raise CameraNetError("unusable DVRIP answer") from None
        if not isinstance(answer, dict):
            raise CameraNetError("unusable DVRIP answer")
        return answer

    async def call(self, msg: int, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            await self.send(msg, payload)
            return await self.receive()
        except (EOFError, OSError, TimeoutError) as err:
            raise CameraNetError(f"DVRIP connection lost ({type(err).__name__})") from None

    async def login(self, username: str, password: str) -> None:
        """One login. Any answer but Ret 100 is LoginRefused."""
        answer = await self.call(DVRIP_LOGIN, {
            "EncryptType": "MD5", "LoginType": "DVRIP-Web",
            "PassWord": sofia_hash(password), "UserName": username,
        })
        ret = _ret(answer)
        if ret != DVRIP_OK:
            raise LoginRefused(f"DVRIP login refused (Ret {ret})")
        sid = str(answer.get("SessionID", ""))
        try:
            session = int(sid, 16)
        except ValueError:
            session = -1
        if not 0 <= session <= 0xFFFFFFFF:
            raise CameraNetError("DVRIP login gave no session id")
        self._session, self.sid = session, sid

    async def net_common(self) -> dict[str, Any]:
        answer = await self.call(DVRIP_GET_CONFIG, {"Name": NET_COMMON, "SessionID": self.sid})
        net = answer.get(NET_COMMON)
        if _ret(answer) != DVRIP_OK or not isinstance(net, dict):
            raise CameraNetError(f"DVRIP read of {NET_COMMON} failed (Ret {_ret(answer)})")
        return net


def _ret(answer: dict[str, Any]) -> int | None:
    try:
        return int(answer.get("Ret"))
    except (TypeError, ValueError):
        return None


@contextlib.asynccontextmanager
async def _dvrip(host: str, port: int, timeout: float) -> AsyncIterator[_Dvrip]:
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(host, port)
    except (OSError, TimeoutError) as err:
        raise CameraNetError(f"no DVRIP answer ({type(err).__name__})") from None
    try:
        yield _Dvrip(reader, writer, timeout)
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            async with asyncio.timeout(1):
                await writer.wait_closed()


def _net_settings(net: dict[str, Any]) -> NetSettings:
    try:
        gateway = xm_hex_to_ip(net["GateWay"]) if net.get("GateWay") else ""
        return NetSettings(
            ip=xm_hex_to_ip(net["HostIP"]), prefix=mask_to_prefix(xm_hex_to_ip(net["Submask"])), gateway=gateway
        )
    except (KeyError, TypeError, ValueError):
        raise CameraNetError(f"unusable {NET_COMMON}") from None


async def dvrip_get_network(
    host: str, username: str, password: str, *, port: int = DVRIP_PORT, timeout: float = 8
) -> NetSettings:
    """An XMEye camera's address, prefix and gateway over DVRIP. One login, never retried."""
    async with _dvrip(host, port, timeout) as conn:
        await conn.login(username, password)
        net = await conn.net_common()
    _LOGGER.debug("DVRIP %s: %s", host, {k: net.get(k) for k in ("HostIP", "Submask", "GateWay")})
    return _net_settings(net)


async def dvrip_set_network(
    host: str, username: str, password: str, *, ip: str, prefix: int, gateway: str,
    port: int = DVRIP_PORT, timeout: float = 8,
) -> None:
    """Set an XMEye camera's address, prefix and gateway over DVRIP. One login, never retried.

    The rest of NetWork.NetCommon is written back as the camera gave it. An empty gateway
    leaves the camera's own. The camera can drop the connection as its address changes: if
    the answer to the change never comes (reset, EOF or timeout), this returns normally and
    the caller reads the settings back at the new address.
    """
    changes = {"HostIP": ip_to_xm_hex(_ipv4(ip, "ip")), "Submask": ip_to_xm_hex(prefix_to_mask(_prefix(prefix)))}
    if gateway:
        changes["GateWay"] = ip_to_xm_hex(_ipv4(gateway, "gateway"))
    async with _dvrip(host, port, timeout) as conn:
        await conn.login(username, password)
        net = await conn.net_common()
        try:
            await conn.send(DVRIP_SET_CONFIG, {"Name": NET_COMMON, NET_COMMON: {**net, **changes}, "SessionID": conn.sid})
        except (OSError, TimeoutError) as err:
            raise CameraNetError(f"DVRIP connection lost ({type(err).__name__})") from None
        try:
            answer = await conn.receive()
        except (EOFError, OSError, TimeoutError) as err:
            _LOGGER.debug("DVRIP %s: no answer to the change (%s); it may have moved", host, type(err).__name__)
            return
    ret = _ret(answer)
    if ret not in DVRIP_SAVED:
        raise CameraNetError(f"DVRIP write of {NET_COMMON} refused (Ret {ret})")
