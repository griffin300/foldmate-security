"""The relay door for paired phones away from home (RELAY, 1.1.59; the owner, 2026-11-23: "we can also
engineer a better connection method other than tor when out of the house for phone remote if an account is
used"; MONETIZATION-PLAN section 14, the wire format in RELAY-WIRE-2026-11-23.md, draft 1).

The relay is a byte pipe. This PC keeps one outbound control WebSocket to the person's Foldmate relay and
dials one data WebSocket per phone stream the relay announces; the bytes on it are the phone's own TLS
connection, which goes into the SAME mutual-TLS server checks the same Wi-Fi door uses (lan_link.py: this
PC's server key, client certificates from this PC's own CA only, each device's recorded certificate,
unexpired, of the current keys, plus this door's own permission and caps). The relay never holds a key
that can read the traffic; no new crypto anywhere. Only after those checks is a loopback connection opened
to the private link's own listener (remote_access.LINK_PORT), recorded as this door with its device
before its first byte, as lan_link records its own.

Off by default, and dormant while accounts are closed: no relay host is set anywhere, so a build never
contacts anything. It connects only while ALL of these hold: the switch is on (Remote, "Through your
Foldmate account"), this PC is signed in to the account (foldmate_account.py gives the relay's host, this
PC's id and a token, always a fresh one), local-only lockdown is off, Foldmate isn't locked (its startup
password), and the private link is wanted with its loopback listener running (as the same Wi-Fi door,
W555). A relay of one's own can be set by hand instead (Remote > Advanced: host, id and token, kept
DPAPI-protected in relay-link.dpapi); the signed-in account goes first. Each phone also needs its own
"relay" permission (turning the switch on gives it once to the phones paired over the private link:
remote_access.relay_once) and the client certificate it enrolled for the same Wi-Fi link (one
certificate serves both doors; POST /api/link/lan/enroll accepts a phone this door permits).

Fast (1.1.77): a phone's stream would wait for this PC to dial its data socket (three round trips to the
relay), so READY_QUIET are kept open ahead of time, READY_BUSY while a phone was here in the last
BUSY_SECONDS (/v1/pc/ready; a relay without it answers 404 and is dialled as before). After a sleep or a
change of network the dead sockets are dropped at once and the backoff starts again.

- TLS over the WebSocket's bytes: ``ssl.MemoryBIO`` pairs and ``SSLContext.wrap_bio`` (an SSLObject), not
  a loopback socketpair. asyncio's own start_tls drives the same SSLObject over memory BIOs, so the TLS
  is the LAN door's, from the same context; and nothing but the one recorded loopback connection to the
  listener exists, so no other loopback socket could ever be taken for this door, nothing reaches a
  socket before the checks, and backpressure is explicit (each piece written and drained before the next
  is read).
- The relay leg is wss only, its certificate checked against the system's trust (a test passes its own),
  no proxy, no compression, no User-Agent, the token in an Authorization header only. Control messages
  are small JSON text frames: the relay's {"t":"open","stream","phone"} and this PC's {"t":"ping"} every
  PING_SECONDS, answered by {"t":"pong"}; no pong for PONG_SECONDS means reconnect, with jittered
  backoff 1 s, 2 s, 4 s ... up to 60 s. A ready data socket's first frame is text, the same "open";
  everything after it is the stream's bytes, as on /v1/pc/accept.
- Host and Origin on this door are https://<pc id>.pc.relay.foldmate (remote_web's boundary), taken only
  from connections this door recorded; their session must be the certificate's device's.
- Revoke, Remove, the phone's own Unpair or Sign out close the device's relay connections at once
  (RemoteStore.on_revoke); its "relay" permission taken away or a new certificate close them within
  TICK_SECONDS. Lockdown, the startup lock, the switch and Lock & stop close the control socket and every
  data socket.
- Caps (the wire format's draft 2): 12 relay connections per phone (two URLSessions of up to 4 each, plus
  long polls), 16 in all, 60 new ones per phone a minute, 16 handshakes at once (a phone opens its 12
  together); a phone (the relay's account device id) with 10 failed handshakes in a minute is refused for
  a minute. The listener takes 32: a phone uses one door at a time, so Tor keeps room.
- The screen view through the relay is Plus (draft 2): on this door only, every /api/screen/ route
  answers 402 "needs_plus" unless plus() says the account has it, and 402 "screen_data_used" once the
  account used its plan's relay data for this month (read from the account server every DATA_SECONDS while
  the screen is shown this way). Wi-Fi and Tor show the screen without either.
- The phone's own account token comes from the phone's own sign-in; this PC never hands out its token
  (nor shows it again in Remote: only whether one is set).
- Nothing is logged: not the host, a token, a stream, a handshake, a request or its content.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import random
import re
import socket as socket_module
import ssl
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import websockets
from fastapi import HTTPException, Request

from bot_shell import account_plan, foldmate_account, i18n, lan_link, lockdown, locks
from bot_shell.lan_link import CHUNK, LOOPBACK, LanKeys, Near, tune
from bot_shell.remote_access import RemoteStore, relay_once
from bot_shell.secure_store import atomic_write, dpapi
from bot_shell.store import StateError

CAPABILITY = "relay"  # remote_access.CAPABILITIES: the device may use this door.
SUFFIX = ".pc.relay.foldmate"  # <pc id>.pc.relay.foldmate: a name the relay matches; never resolved.
CONTROL_PATH = "/v1/pc/control"
ACCEPT_PATH = "/v1/pc/accept/"
READY_PATH = "/v1/pc/ready"
READY_QUIET, READY_BUSY = 1, 4  # Data sockets kept open ahead of a phone's streams (the relay takes 4).
BUSY_SECONDS = 600.0
DATA_SECONDS = 60.0  # How old this month's relay data may be while the screen is shown.
SLEPT_SECONDS = 20.0  # The watcher's half second took this long: the PC slept, and its sockets are dead.
ROUTE_SECONDS = 5.0  # How often the PC's own address is looked at: another one is another network.
PING = json.dumps({"t": "ping"}, separators=(",", ":"))
PING_SECONDS = 25.0
PONG_SECONDS = 40.0  # A pong is due at once after each ping; one missing this long is a dead socket.
BACKOFF_FIRST = 1.0
BACKOFF_MOST = 60.0
OPEN_SECONDS = 10.0  # The relay's WebSocket handshake, TLS included.
CLOSE_SECONDS = 2.0
DEVICE_CONNECTIONS = 12  # Per phone (draft 2).
TOTAL_CONNECTIONS = 16  # Per PC (draft 2).
DEVICE_OPENS = lan_link.DEVICE_OPENS  # New connections per phone per minute (60).
HANDSHAKES = 16  # At once: a phone opens its 12 tunnels together.
HANDSHAKE_SECONDS = lan_link.HANDSHAKE_SECONDS
FAILURES = lan_link.FAILURES  # Failed handshakes per phone per FAILURE_SECONDS, then refused as long.
FAILURE_SECONDS = lan_link.FAILURE_SECONDS
SOURCES = lan_link.SOURCES
UPSTREAM_SECONDS = lan_link.UPSTREAM_SECONDS
IDLE_SECONDS = lan_link.IDLE_SECONDS
TICK_SECONDS = lan_link.TICK_SECONDS
CONTROL_LIMIT = 4096  # A control message is a few dozen bytes.
FRAME_LIMIT = 2**20  # One data frame from the relay.
STREAM = re.compile(r"[0-9a-f]{32}")  # The relay's stream id: 128 bits, hex.
PHONE = re.compile(r"[A-Za-z0-9_-]{1,64}")  # The relay's word for the phone's account device.
PC_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")  # One DNS label: <pc id>.pc.relay.foldmate.
NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
IPV4 = re.compile(r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}")
TOKEN = re.compile(r"[\x21-\x7e]{16,512}")  # Printable ASCII, no space: a bearer token.
HOST_LIMIT = 253 + 6
# Why the door isn't connecting: fixed codes, for the phone and this PC's Remote tab.
GATE = ("unsupported", "off", "signed_out", "setup", "lockdown", "app_locked", "link_off")
TRIES = ("connecting", "unreachable", "refused", "keys")  # While the gate is open.
# GET /api/link/relay's why_not (draft 2): the gate's codes in the phone's five words.
PHONE_WHY = {
    "unsupported": "off",
    "off": "off",
    "signed_out": "no_account",
    "setup": "no_account",
    "lockdown": "lockdown",
    "app_locked": "off",  # Never seen: the phone app answers 423 to every route while Foldmate is locked.
    "link_off": "off",
}
SCREEN = "/api/screen/"  # The screen and screen-control routes (remote_screen.py, screen_audio.py).


def account_live() -> bool:
    """Accounts are open: the account connection is shown (foldmate_account.live, the one switch)."""
    return foldmate_account.live()


def plus() -> bool:
    """Whether this PC's plan shows the screen through the relay (draft 2; account_plan.py)."""
    return account_plan.may(account_plan.RELAY_SCREEN)


def own_address(peer: tuple[str, int] | None) -> str | None:
    """The address this PC would reach the relay from now; None without a network, or before it was first connected. A
    datagram socket pointed at the relay's address sends nothing: Windows only picks the route."""
    if peer is None:
        return None
    family = socket_module.AF_INET6 if ":" in peer[0] else socket_module.AF_INET
    with contextlib.suppress(OSError), socket_module.socket(family, socket_module.SOCK_DGRAM) as probe:
        probe.connect(peer)
        return str(probe.getsockname()[0])
    return None


class RelayError(OSError):
    """Why the relay door can't do something. Never holds a token, a host or a stream."""


def relay_host(value: Any) -> str:
    """The relay's host for wss://, as the person (or accounts, later) gives it: a DNS name or an IPv4
    address, an optional port, lowercased; "wss://" or "https://" before it is taken off. Never a path,
    a user, IPv6, or a name under relay.foldmate (a name the relay matches, never one it dials)."""
    problem = StateError("Enter the relay's address, like relay.example.com")
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= HOST_LIMIT + 8:
        raise problem
    text = value.strip().lower()
    for scheme in ("wss://", "https://"):
        if text.startswith(scheme):
            text = text[len(scheme) :]
    text = text.rstrip("/")
    host, _, port = text.partition(":")
    if port:
        if not port.isdigit() or port.startswith("0") or not 1 <= int(port) <= 65535:
            raise problem
    if (
        len(text) > HOST_LIMIT
        or not (NAME.fullmatch(host) or IPV4.fullmatch(host))
        or host == "relay.foldmate"
        or host.endswith(".relay.foldmate")
    ):
        raise problem
    return host if not port or port == "443" else f"{host}:{port}"


def pc_id(value: Any) -> str:
    """This PC's account device id: one DNS label (it names <pc id>.pc.relay.foldmate)."""
    if not isinstance(value, str) or not PC_ID.fullmatch(value.strip().lower()):
        raise StateError("Enter this computer's account ID: letters, numbers and dashes")
    return value.strip().lower()


def device_token(value: Any) -> str:
    """This PC's device token for the relay: 16 to 512 printable characters, no spaces."""
    if not isinstance(value, str) or not TOKEN.fullmatch(value.strip()):
        raise StateError("Enter this computer's device token")
    return value.strip()


class RelaySettings:
    """The relay's host, this PC's account id and its device token, kept like the same Wi-Fi link's keys:
    DPAPI-protected beside the profile (relay-link.dpapi). A relay of the person's own, entered by hand
    (Remote > Advanced); a signed-in account needs none of it. Read once, when first needed: a PC that never
    uses the relay never reads it. An unreadable file is set aside, as nothing set."""

    def __init__(
        self,
        path: Path,
        *,
        protect: Callable[[bytes], bytes] | None = None,
        unprotect: Callable[[bytes], bytes] | None = None,
    ) -> None:
        self.path = path
        self.protect = protect or dpapi
        self.unprotect = unprotect or (lambda data: dpapi(data, decrypt=True))
        self.read = False
        self.host: str | None = None
        self.pc: str | None = None
        self.token: str | None = None

    def __repr__(self) -> str:
        return f"<RelaySettings {'set' if self.complete else 'not set'}>"  # Never a token or a host.

    def ensure(self) -> None:
        if self.read:
            return
        self.read = True
        if not self.path.exists():
            return
        try:
            data = json.loads(self.unprotect(self.path.read_bytes()))
            if not isinstance(data, dict) or data.get("version") != 1:
                raise ValueError
            self.host = relay_host(data["host"]) if data.get("host") is not None else None
            self.pc = pc_id(data["pc"]) if data.get("pc") is not None else None
            self.token = device_token(data["token"]) if data.get("token") is not None else None
        except (OSError, ValueError, TypeError, KeyError, StateError):
            self.host = self.pc = self.token = None
            with contextlib.suppress(OSError):
                self.path.replace(self.path.with_name(self.path.name + ".unreadable"))

    @property
    def complete(self) -> bool:
        self.ensure()
        return bool(self.host and self.pc and self.token)

    def save(self, host: str | None, pc: str | None, token: str | None) -> None:
        """Checked values (None: not set) replace the saved ones."""
        record = {"version": 1, "host": host, "pc": pc, "token": token}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(self.path, self.protect(json.dumps(record).encode()))
        self.read, self.host, self.pc, self.token = True, host, pc, token


def trusted() -> ssl.SSLContext:
    """The relay leg's TLS: the system's trust and the host's name checked, TLS 1.2 at least."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if foldmate_account._development() and (ca := os.environ.get("FOLDMATE_RELAY_CA")):
        context.load_verify_locations(cafile=ca)  # A relay on this PC, for development only.
    return context


@dataclass(eq=False)
class Relayed:
    """One phone connection through the relay: its data WebSocket, the inner TLS on memory BIOs, and
    the loopback connection to the phone app once the checks passed."""

    near: Near
    socket: Any  # websockets' ClientConnection.
    tls: ssl.SSLObject
    incoming: ssl.MemoryBIO
    outgoing: ssl.MemoryBIO
    upstream: asyncio.StreamWriter | None = None
    key: tuple[str, int] | None = None  # Its loopback socket, as the phone app sees it.
    last: float = 0.0
    tasks: list[asyncio.Task[None]] = field(default_factory=list)
    sending: asyncio.Lock = field(default_factory=asyncio.Lock)  # TLS records leave in order.


def abort(socket: Any) -> None:
    """Close a WebSocket's connection now, both ways (no close handshake)."""
    transport = getattr(socket, "transport", None)
    if transport is not None:
        with contextlib.suppress(Exception):
            transport.abort()


class RelayLink:
    """One relay door per Foldmate, in front of the private link's loopback listener.

    remote: the paired devices (its "relay_enabled" is the switch); link, listener: the private link and
    its Gateway; keys: the same Wi-Fi link's (lan_link.LanKeys: one CA, one server key, one certificate per
    phone for both doors); store: the profile, for its startup lock; settings: relay-link.dpapi. trust:
    the relay leg's TLS (tests: their own CA). jitter: the backoff's random part (tests)."""

    def __init__(
        self,
        remote: RemoteStore,
        link: Any,
        listener: Any,
        keys: LanKeys | None,
        *,
        settings: RelaySettings,
        store: Any = None,
        trust: Callable[[], ssl.SSLContext] = trusted,
        supported: bool | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
        jitter: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self.remote, self.link, self.listener = remote, link, listener
        self.keys, self.store, self.settings = keys, store, settings
        self.trust = trust
        self.trusted: ssl.SSLContext | None = None  # trust(), made once (the system's store is read once).
        self.supported = (sys.platform == "win32") if supported is None else supported
        self.clock, self.wall, self.jitter = clock, wall, jitter
        self.pause = asyncio.sleep  # The backoff's wait (tests: none).
        self.link_wanted = False  # As the same Wi-Fi door's (W555): remote_web sets and clears it.
        self.context: ssl.SSLContext | None = None
        self.context_generation = 0
        self.building: asyncio.Lock | None = None
        self.watcher: asyncio.Task[None] | None = None
        self.controller: asyncio.Task[None] | None = None
        self.control: Any = None  # The control WebSocket while it's open.
        self.online = False  # The relay answered a ping on the control socket now open.
        self.why: str | None = None  # TRIES, while the gate is open.
        self.streams: set[asyncio.Task[None]] = set()  # Streams being accepted or handshaking.
        self.connections: set[Relayed] = set()
        self.peers: dict[tuple[str, int], Near] = {}
        self.handshaking = 0
        self.failures: dict[str, list[float]] = {}
        self.opened: dict[str, list[float]] = {}
        self.loop: asyncio.AbstractEventLoop | None = None
        self.waiting: set[asyncio.Task[None]] = set()  # Ready data sockets, not yet a stream's.
        self.ready_known = True  # False: this relay has no /v1/pc/ready.
        self.visited = -1e9  # When a phone's stream last came.
        self.using: tuple[str | None, str | None] | None = None  # The host and PC id now connected with.
        self.hurry: asyncio.Event | None = None  # Try again now: the PC woke, or its network changed.
        self.peer: tuple[str, int] | None = None  # The relay's address, as last connected.
        self.data: dict[str, Any] | None = None  # GET /v1/relay's answer, and when it was read.
        self.data_read = -1e9
        self.data_task: asyncio.Task[None] | None = None

    def __repr__(self) -> str:
        return f"<RelayLink {'on' if self.online else 'off'}>"  # Never a host, a token or a stream.

    # ---- the switch and the gate ------------------------------------------------------
    @property
    def enabled(self) -> bool:
        return bool(self.remote.data.get("relay_enabled") is True and not self.remote.load_error)

    def set_enabled(self, value: Any) -> None:
        if type(value) is not bool:
            raise StateError("Choose the account connection on or off")
        with self.remote.lock:
            self.remote.data["relay_enabled"] = value
            if value:
                for device in self.remote.data["devices"].values():
                    relay_once(device)
            self.remote.save()

    # ---- the account, or a relay of one's own -------------------------------------------
    def details(self) -> tuple[str | None, str | None]:
        """(the relay's host, this PC's id there): the signed-in account's, else what was entered by hand."""
        device = foldmate_account.device()
        host = foldmate_account.relay()
        if device and host and PC_ID.fullmatch(device):
            return host, device
        self.settings.ensure()
        return (self.settings.host, self.settings.pc) if self.settings.complete else (None, None)

    async def bearer(self) -> str | None:
        """The token for the relay: the account's, always one that still holds, else the one entered by hand."""
        if foldmate_account.device() and foldmate_account.relay():
            return await foldmate_account.token()
        return self.settings.token if self.settings.complete else None

    def link_on(self) -> bool:
        """The private link is wanted and its loopback listener runs (W555), as for the same Wi-Fi door."""
        return bool(self.link_wanted and getattr(self.listener, "running", False))

    def keeps_listener(self) -> bool:
        """remote_web: the listener stays up when Tor ends or fails, while this switch is on and the link
        is wanted."""
        return bool(self.enabled and self.link_wanted)

    async def link_ended(self) -> None:
        """The private link is turned off, replaced or stopped: the door closes at once."""
        self.link_wanted = False
        await self.close_all()

    def app_locked(self) -> bool:
        view = locks.VIEWS.get(self.store) if self.store is not None else None
        try:
            return bool(view is not None and view.app_locked())
        except Exception:  # An unreadable lock state counts as locked.
            return True

    def gate(self) -> str | None:
        """Why the door may not connect now (GATE codes), or None."""
        if not self.supported or self.keys is None or not account_live():
            return "unsupported"
        if not self.enabled:
            return "off"
        if self.details() == (None, None):
            return "signed_out" if foldmate_account.relay() and not self.settings.host else "setup"
        if lockdown.active():
            return "lockdown"
        if self.app_locked():
            return "app_locked"
        if not self.link_on():
            return "link_off"
        return None

    def door(self) -> str | None:
        """This door's Host while it may serve: <pc id>.pc.relay.foldmate."""
        return f"{self.details()[1]}{SUFFIX}" if self.gate() is None else None

    # ---- devices ----------------------------------------------------------------------
    def permitted(self, device: dict[str, Any] | None) -> bool:
        """Paired over the private link, and allowed to use this door."""
        return bool(
            isinstance(device, dict)
            and device.get("via") == "onion"
            and CAPABILITY in (device.get("capabilities") or [])
        )

    def current(self, device_id: str, fingerprint: str) -> bool:
        """This device may use the door with the certificate whose SHA-256 is ``fingerprint``: its
        recorded one (the same Wi-Fi link's record), of the current keys, not expired."""
        with self.remote.lock:
            device = self.remote.data["devices"].get(device_id)
            return bool(
                self.permitted(device)
                and lan_link.recorded(device, fingerprint, self.keys, self.wall())
            )

    def certified(self, der: bytes | None) -> str | None:
        """The device a client certificate belongs to, for this door, or None."""
        device_id = lan_link.certificate_device(der)
        if device_id is None or der is None:
            return None
        return device_id if self.current(device_id, hashlib.sha256(der).hexdigest()) else None

    def may_enroll(self, device: dict[str, Any] | None) -> bool:
        """POST /api/link/lan/enroll for this door (one certificate serves both): the switch on, not
        under lockdown or the startup lock, and the device allowed to use the door."""
        return bool(
            self.supported
            and self.keys is not None
            and self.enabled
            and not lockdown.active()
            and not self.app_locked()
            and self.permitted(device)
        )

    # ---- the phone's route ------------------------------------------------------------
    def why_for(self, device: dict[str, Any]) -> str | None:
        """The phone's why_not (PHONE_WHY), or None: it may connect through the relay now."""
        why = self.gate()
        if why is not None:
            return PHONE_WHY.get(why, "off")
        if not self.permitted(device):
            return "not_permitted"
        if self.keys is None or self.enrolled(device) is None:
            return "not_enrolled"
        return None

    def enrolled(self, device: dict[str, Any]) -> dict[str, Any] | None:
        """The device's client certificate record (the same Wi-Fi link's), of the current keys and
        unexpired, or None."""
        record = device.get("lan_cert")
        if (
            not isinstance(record, dict)
            or self.keys is None
            or record.get("generation") != self.keys.generation
            or not isinstance(record.get("expires"), int | float)
            or record["expires"] <= self.wall()
        ):
            return None
        return record

    async def ready_keys(self) -> None:
        """The keys loaded (in a thread), so the pin and the generation can be shown: the phone may ask
        before the door has made its context."""
        keys = self.keys
        if keys is not None and not keys.loaded and self.gate() is None:
            with contextlib.suppress(OSError, ValueError, StateError, lan_link.LanError):
                await asyncio.to_thread(keys.load)

    def phone_view(self, device: dict[str, Any]) -> dict[str, Any]:
        """GET /api/link/relay, in /api/link/lan's shape (draft 2): whether this phone can connect through
        the relay now, or why not; the relay's host, this PC's account id, the server key's pin (the same
        Wi-Fi door's: one server key) and its generation once it may; its certificate's state always."""
        with self.remote.lock:
            found = dict(self.remote.data["devices"].get(device["id"]) or {})
        why = self.why_for(found) if found else "not_permitted"
        keys = self.keys
        shown = why in {None, "not_enrolled"} and keys is not None and keys.loaded
        record = self.enrolled(found) if found else None
        expires = record["expires"] if record else None
        return {
            "available": why is None,
            "why_not": why,
            "host": self.details()[0] if shown else None,
            "pc": self.details()[1] if shown else None,
            "spki_sha256": keys.pin if shown and keys is not None else None,
            "generation": keys.generation if shown and keys is not None else None,
            "enrolled": record is not None,
            "expires": int(expires) if expires else None,
            "renew": record is None or expires - self.wall() < lan_link.RENEW_DAYS * 86400,
        }

    # ---- the door, for the phone app ---------------------------------------------------
    def near(self, client: Any) -> Near | None:
        """The relayed connection the phone app sees as ``client`` (scope["client"]), or None."""
        if (
            not isinstance(client, tuple | list)
            or len(client) != 2
            or not isinstance(client[0], str)
            or type(client[1]) is not int
        ):
            return None
        return self.peers.get((client[0], client[1]))

    def refusal(self, request: Any, near: Near, cookie: str) -> Any:
        """remote_web's boundary, for a relayed connection: this door still open for the same PC id,
        its own name as Host, and the session of the very device whose certificate it carries."""
        from bot_shell.remote_web import UNPAIRED, refusal

        if self.door() != near.host:
            return refusal(403, "The account connection is off on the PC.", "relay_off")
        if (request.headers.get("host") or "").lower() not in {near.host, f"{near.host}:443"}:
            return refusal(403, "This is not this computer's account address.")
        found = self.remote.authenticate(request.cookies.get(cookie), None, "onion")
        if found is None or found["id"] != near.device:
            return refusal(401, UNPAIRED, "unpaired")
        if not self.current(near.device, near.fingerprint):
            return refusal(403, "This phone may not connect through your account.", "not_permitted")
        if request.url.path.startswith(SCREEN):
            # Draft 2: the screen view and its control through the relay are Plus, up to the plan's data for the month.
            if not plus():
                return refusal(402, "Seeing this computer's screen through your account needs Plus.", "needs_plus")
            self.read_data()
            if self.data is not None and self.data["used_bytes"] >= self.data["screen_bytes"]:
                return refusal(
                    402, "This month's data for the screen through your account is used. Wi-Fi and Tor still show it.", "screen_data_used"
                )
        return None

    def read_data(self) -> None:
        """Read the account's relay data again when it is old, beside the request that asked: it waits for nothing."""
        if self.data_task is not None or self.clock() - self.data_read < DATA_SECONDS or not foldmate_account.device():
            return
        try:
            self.data_task = asyncio.get_running_loop().create_task(self._read_data())
        except RuntimeError:
            return

    async def _read_data(self) -> None:
        try:
            session = foldmate_account.session()
            if session is not None:
                found = await asyncio.to_thread(session.ask, "/v1/relay")
                if all(type(found.get(name)) is int for name in ("screen_bytes", "used_bytes")):
                    self.data = found
        except (OSError, StateError):
            pass  # Not reachable now: the relay itself counts too.
        finally:
            self.data_read, self.data_task = self.clock(), None

    def origins(self, near: Near) -> set[str]:
        """The Origins a POST on a relayed connection may carry: https://<pc id>.pc.relay.foldmate, with
        or without the explicit :443 (iOS's relay hop sends the port)."""
        return {near.origin, f"{near.origin}:443"}

    def still_open(self, near: Near) -> bool:
        """A long poll's re-check of a relayed connection (remote_web's open_now)."""
        return self.door() == near.host and self.current(near.device, near.fingerprint)

    # ---- running ----------------------------------------------------------------------
    def wake(self) -> None:
        """Start following the gate (the switch is on): from the switch, the settings and the private
        link's own "on". Safe to call again."""
        if not self.enabled or self.gate() == "unsupported":
            return
        self.loop = asyncio.get_running_loop()
        if self.watcher is None or self.watcher.done():
            self.watcher = asyncio.ensure_future(self._watch())

    async def _watch(self) -> None:
        # Told of a sign-in or sign-out at once; the tick would see it half a second later.
        wake = asyncio.Event()
        loop = asyncio.get_running_loop()
        forget = foldmate_account.on_change(lambda: loop.call_soon_threadsafe(wake.set))
        self.hurry = asyncio.Event()
        looked, address, last = self.clock(), None, self.wall()
        try:
            while self.enabled and self.gate() != "unsupported":
                if self.gate() is None:
                    if self.using is not None and self.using != self.details():
                        await self.close_all()  # Another account, or another relay.
                    if self.controller is None or self.controller.done():
                        self.why = self.why or "connecting"
                        self.using = self.details()
                        self.controller = asyncio.ensure_future(self._control())
                else:
                    await self.close_all()
                self.sweep()
                wake.clear()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(wake.wait(), TICK_SECONDS)
                slept, last = self.wall() - last > SLEPT_SECONDS, self.wall()
                if slept or self.clock() - looked >= ROUTE_SECONDS:
                    before, address, looked = address, own_address(self.peer), self.clock()
                    if slept or (before is not None and address is not None and address != before):
                        self.moved()
                    address = address or before  # Without a network for a while: what it was is kept.
        finally:
            forget()
            await self.close_all()

    def moved(self) -> None:
        """The PC woke, or is on another network: its sockets to the relay are dead though nothing says so. Drop them, and
        connect now instead of after the backoff."""
        self.close_device(None)
        self.drop_ready()
        abort(self.control)
        if self.hurry is not None:
            self.hurry.set()

    def drop_ready(self) -> None:
        for task in list(self.waiting):
            task.cancel()

    async def restart(self) -> None:
        """New settings: the control socket and every relayed connection close, and the watcher
        connects again with the new ones."""
        await self.close_all()
        self.context = None
        self.wake()

    async def close_all(self) -> None:
        """No control socket, no stream being accepted, no relayed connection."""
        controller, self.controller = self.controller, None
        if controller is not None and controller is not asyncio.current_task():
            controller.cancel()
        abort(self.control)
        self.control, self.online, self.why, self.using = None, False, None, None
        self.data, self.data_read = None, -1e9
        self.drop_ready()
        for task in list(self.streams):
            if task is not asyncio.current_task():
                task.cancel()
        self.close_device(None)
        if controller is not None and controller is not asyncio.current_task():
            await asyncio.gather(controller, return_exceptions=True)

    async def stop(self) -> None:
        """Lock & stop, lockdown, Exit, the host's shutdown (remote_web.stop_private_link): no socket to
        the relay and no relayed connection is left. The switch keeps its place."""
        watcher, self.watcher = self.watcher, None
        if watcher is not None and watcher is not asyncio.current_task():
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)
        await self.close_all()

    def follow(self) -> None:
        """A device's access ending (RemoteStore.on_revoke) closes its relayed connections at once."""
        earlier = self.remote.on_revoke

        def revoked(device_id: str | None) -> None:
            try:
                earlier(device_id)
            finally:
                self.close_device(device_id)

        self.remote.on_revoke = revoked

    def close_device(self, device_id: str | None) -> None:
        """Close the relayed connections of device_id (None: all) now, from any thread."""
        loop = self.loop
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if loop is not None and running is not loop and not loop.is_closed():
            loop.call_soon_threadsafe(self.close_device, device_id)
            return
        for relayed in list(self.connections):
            if device_id is None or relayed.near.device == device_id:
                self.drop(relayed)

    def drop(self, relayed: Relayed) -> None:
        """Close one relayed connection, both ways, at once. Its door entry goes first, so a later
        loopback connection on the same port is never taken for this door."""
        if relayed.key is not None:
            self.peers.pop(relayed.key, None)
        self.connections.discard(relayed)
        if relayed.upstream is not None:
            with contextlib.suppress(Exception):
                relayed.upstream.transport.abort()
        abort(relayed.socket)
        for task in relayed.tasks:
            if task is not asyncio.current_task():
                task.cancel()

    def sweep(self) -> None:
        """Relayed connections whose device may no longer use the door (permission taken away, another
        certificate, its keys or time ended, another PC id), or idle past IDLE_SECONDS, close."""
        now, door = self.clock(), self.door()
        for relayed in list(self.connections):
            near = relayed.near
            if (
                now - relayed.last > IDLE_SECONDS
                or near.host != door
                or not self.current(near.device, near.fingerprint)
            ):
                self.drop(relayed)

    # ---- the relay ----------------------------------------------------------------------
    async def _dial(self, path: str, limit: int) -> Any:
        """One WebSocket to the relay: wss only, the relay's certificate checked, no proxy and no
        compression, the device token in the Authorization header. Refused under local-only lockdown
        before anything is resolved or sent, and without the settings."""
        if lockdown.active():
            raise RelayError("Local-only lockdown is on.")
        host = self.details()[0]
        token = await self.bearer()
        if not host or not token or lockdown.active():
            raise RelayError("The account connection isn't set up.")
        if self.trusted is None:
            self.trusted = self.trust()
        try:
            return await websockets.connect(
                f"wss://{host}{path}",
                ssl=self.trusted,
                additional_headers={"Authorization": f"Bearer {token}"},
                user_agent_header=None,
                proxy=None,
                compression=None,
                open_timeout=OPEN_SECONDS,
                ping_interval=None,
                close_timeout=CLOSE_SECONDS,
                max_size=limit,
            )
        except websockets.InvalidStatus as exc:
            if exc.response.status_code == 401:
                foldmate_account.refused(token)  # The account's own token: the next try brings a new one.
            raise

    async def _context(self) -> ssl.SSLContext:
        """The inner TLS server's context: the same Wi-Fi door's (LanKeys.context), made again when the
        keys' generation changed."""
        keys = self.keys
        if keys is None:
            raise RelayError("No keys")
        if self.building is None:
            self.building = asyncio.Lock()
        async with self.building:
            if self.context is None or self.context_generation != keys.generation:
                await asyncio.to_thread(keys.load)
                self.context = await asyncio.to_thread(keys.context)
                self.context_generation = keys.generation
            return self.context

    async def _control(self) -> None:
        """The control socket, kept open while the gate is: reconnected with jittered backoff (1 s, 2 s,
        4 s ... up to BACKOFF_MOST); a session that answered a ping starts the backoff again."""
        backoff = BACKOFF_FIRST
        while self.gate() is None:
            healthy = False
            try:
                self.context = None  # The keys again (a renewed server certificate) at each connect.
                await self._context()
            except (OSError, ValueError, ssl.SSLError, StateError, lan_link.LanError):
                self.why = "keys"
            else:
                try:
                    socket = await self._dial(CONTROL_PATH, CONTROL_LIMIT)
                except websockets.InvalidStatus as exc:
                    status = getattr(getattr(exc, "response", None), "status_code", None)
                    self.why = "refused" if status in (401, 403) else "unreachable"
                except (OSError, TimeoutError, websockets.WebSocketException):
                    self.why = "unreachable"
                else:
                    self.control = socket
                    with contextlib.suppress(Exception):
                        self.peer = tuple(socket.remote_address[:2])
                    try:
                        healthy = await self._session(socket)
                    finally:
                        if self.control is socket:
                            self.control, self.online = None, False
                        abort(socket)
            if healthy:
                backoff = BACKOFF_FIRST
                self.why = "connecting"
            if await self._rest(self.jitter(backoff / 2, backoff)):
                backoff = BACKOFF_FIRST
            else:
                backoff = min(backoff * 2, BACKOFF_MOST)

    async def _rest(self, seconds: float) -> bool:
        """The backoff's wait. True: cut short, the PC woke or its network changed."""
        hurry = self.hurry
        if hurry is None:
            await self.pause(seconds)
            return False
        waiting = asyncio.ensure_future(self.pause(seconds))
        hurried = asyncio.ensure_future(hurry.wait())
        try:
            await asyncio.wait({waiting, hurried}, return_when=asyncio.FIRST_COMPLETED)
            return hurry.is_set()
        finally:
            hurry.clear()
            for task in (waiting, hurried):
                task.cancel()
            await asyncio.gather(waiting, hurried, return_exceptions=True)

    # ---- data sockets kept ready ----------------------------------------------------------
    def keep_ready(self) -> None:
        """As many data sockets open ahead as wanted now. Called when the relay answers, and when one was taken."""
        if not self.ready_known or not self.online or self.gate() is not None:
            return
        wanted = READY_BUSY if self.clock() - self.visited < BUSY_SECONDS else READY_QUIET
        for _ in range(wanted - len(self.waiting)):
            task = asyncio.ensure_future(self._ready())
            self.waiting.add(task)
            task.add_done_callback(self.waiting.discard)

    async def _ready(self) -> None:
        """One data socket ahead of its stream: pinged while it waits, then it carries the stream the relay names on it."""
        socket: Any = None
        taken = False
        try:
            socket = await self._dial(READY_PATH, FRAME_LIMIT)
            while True:
                try:
                    first = await asyncio.wait_for(socket.recv(), PING_SECONDS)
                    break
                except TimeoutError:
                    pong = await socket.ping()
                    await asyncio.wait_for(pong, PONG_SECONDS - PING_SECONDS if PONG_SECONDS > PING_SECONDS else PONG_SECONDS)
            order = json.loads(first) if isinstance(first, str) else None
            if isinstance(order, dict) and order.get("t") == "open":
                self.waiting.discard(asyncio.current_task())  # Its place is free: another is opened below.
                taken = self._open(order.get("stream"), order.get("phone"), socket)
                self.keep_ready()
        except websockets.InvalidStatus as exc:
            if exc.response.status_code in (404, 405):
                self.ready_known = False
        except (OSError, TimeoutError, ValueError, websockets.WebSocketException):
            pass  # The next pong or stream opens another.
        finally:
            if socket is not None and not taken:
                abort(socket)

    async def _session(self, socket: Any) -> bool:
        """One control socket: a ping now and every PING_SECONDS, the relay's opens taken. Ends when it
        closes, the gate closes, or no pong came for PONG_SECONDS. True: the relay answered a ping."""
        healthy = False
        last = self.clock()
        try:
            await socket.send(PING)
            due = self.clock() + PING_SECONDS
            while self.gate() is None:
                now = self.clock()
                if now - last > PONG_SECONDS:
                    return healthy  # No pong: reconnect.
                try:
                    message = await asyncio.wait_for(
                        socket.recv(), max(0.05, min(due, last + PONG_SECONDS) - now)
                    )
                except TimeoutError:
                    if self.clock() >= due:
                        await socket.send(PING)
                        due = self.clock() + PING_SECONDS
                    continue
                if not isinstance(message, str):
                    return healthy  # Binary on the control socket: not this protocol.
                try:
                    order = json.loads(message)
                except ValueError:
                    continue
                if not isinstance(order, dict):
                    continue
                if order.get("t") == "pong":
                    last, healthy = self.clock(), True
                    self.online, self.why = True, None
                    self.keep_ready()
                elif order.get("t") == "open":
                    self._open(order.get("stream"), order.get("phone"))
        except (websockets.ConnectionClosed, OSError):
            pass
        return healthy

    def _open(self, stream: Any, phone: Any, socket: Any = None) -> bool:
        """The relay's "open": a data socket is dialled for it (or ``socket``, one kept ready, is it), unless
        the gate or a cap says no (the relay then answers the phone 504, or its stream ends). True: taken."""
        if not isinstance(stream, str) or not STREAM.fullmatch(stream):
            return False
        self.visited = self.clock()
        who = phone if isinstance(phone, str) and PHONE.fullmatch(phone) else ""
        if (
            self.gate() is not None
            or len(self.streams) >= TOTAL_CONNECTIONS + HANDSHAKES  # Live ones and those being accepted.
            or len(self.connections) >= TOTAL_CONNECTIONS
            or self._failing(who)
        ):
            return False
        task = asyncio.ensure_future(self._stream(stream, who, socket))
        self.streams.add(task)
        task.add_done_callback(self.streams.discard)
        self.keep_ready()  # A phone is here: more than the quiet number.
        return True

    # ---- one connection ---------------------------------------------------------------
    def _failing(self, who: str) -> bool:
        times = [t for t in self.failures.get(who, []) if t > self.clock() - FAILURE_SECONDS]
        if times:
            self.failures[who] = times
        else:
            self.failures.pop(who, None)
        return len(times) >= FAILURES

    def _failed(self, who: str) -> None:
        self.failures.setdefault(who, []).append(self.clock())
        if len(self.failures) > SOURCES:  # The oldest go first.
            for stale in sorted(self.failures, key=lambda s: self.failures[s][-1])[
                : len(self.failures) - SOURCES
            ]:
                self.failures.pop(stale, None)

    def _opens(self, device_id: str) -> bool:
        now = self.clock()
        times = [t for t in self.opened.get(device_id, []) if t > now - 60]
        if len(times) >= DEVICE_OPENS:
            self.opened[device_id] = times
            return False
        self.opened[device_id] = [*times, now]
        return True

    async def _stream(self, stream: str, who: str, socket: Any = None) -> None:
        """One phone stream: its data socket, the inner TLS handshake on its bytes, the checks, then
        the loopback connection. Nothing reaches the listener before the checks pass."""
        if self.handshaking >= HANDSHAKES:
            abort(socket)
            return
        self.handshaking += 1
        relayed: Relayed | None = None
        shook = False
        try:
            try:
                context = await self._context()
                if socket is None:
                    socket = await self._dial(ACCEPT_PATH + stream, FRAME_LIMIT)
                incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
                tls = context.wrap_bio(incoming, outgoing, server_side=True)
                shook = True
                await asyncio.wait_for(
                    self._handshake(socket, tls, incoming, outgoing), HANDSHAKE_SECONDS
                )
            except (
                OSError,
                TimeoutError,
                ssl.SSLError,
                ValueError,
                StateError,
                lan_link.LanError,
                websockets.WebSocketException,
            ):
                if shook:
                    self._failed(who)
                return
            finally:
                self.handshaking -= 1
            der = tls.getpeercert(binary_form=True)
            device = self.certified(der)
            door = self.door()
            # Before a single byte is forwarded: its certificate is its device's current one, and the
            # door, the gate and the caps still allow it.
            if (
                device is None
                or der is None
                or door is None
                or sum(r.near.device == device for r in self.connections) >= DEVICE_CONNECTIONS
                or len(self.connections) >= TOTAL_CONNECTIONS
                or not self._opens(device)
            ):
                if device is None:
                    self._failed(who)
                return
            relayed = Relayed(
                Near(device, hashlib.sha256(der).hexdigest(), door),
                socket,
                tls,
                incoming,
                outgoing,
                last=self.clock(),
            )
            self.connections.add(relayed)
            await self._forward(relayed)
        finally:
            if relayed is not None:
                self.drop(relayed)
            abort(socket)  # After a clean close too: nothing is left open, a cancel included.

    async def _handshake(
        self, socket: Any, tls: ssl.SSLObject, incoming: ssl.MemoryBIO, outgoing: ssl.MemoryBIO
    ) -> None:
        """The inner TLS handshake, its records carried in binary frames both ways."""
        try:
            while True:
                try:
                    tls.do_handshake()
                except ssl.SSLWantReadError:
                    if pending := outgoing.read():
                        await socket.send(pending)
                    data = await socket.recv()
                    if not isinstance(data, bytes) or not data:
                        raise ValueError("Not TLS") from None
                    incoming.write(data)
                    continue
                if pending := outgoing.read():
                    await socket.send(pending)
                return
        except ssl.SSLError:
            # The alert OpenSSL wrote, so the phone hears why (best effort), then the error stands.
            with contextlib.suppress(Exception):
                if pending := outgoing.read():
                    await asyncio.wait_for(socket.send(pending), CLOSE_SECONDS)
            raise

    async def _send(self, relayed: Relayed) -> None:
        """Whatever TLS wrote, in one binary frame, in order (drained before the next)."""
        async with relayed.sending:
            if data := relayed.outgoing.read():
                await relayed.socket.send(data)

    async def _forward(self, relayed: Relayed) -> None:
        port = getattr(self.listener, "port", None)
        try:
            upstream_reader, upstream = await asyncio.wait_for(
                asyncio.open_connection(LOOPBACK, port, limit=CHUNK), UPSTREAM_SECONDS
            )
        except (OSError, TimeoutError):
            return
        relayed.upstream = upstream
        if relayed not in self.connections:  # Closed while it connected.
            upstream.transport.abort()
            return
        tune(upstream)
        local = upstream.get_extra_info("sockname")
        if not isinstance(local, tuple) or len(local) < 2:
            return
        relayed.key = (str(local[0]), int(local[1]))
        self.peers[relayed.key] = relayed.near  # The door, before the first byte.
        to_pc = asyncio.ensure_future(self._to_pc(relayed, upstream))
        to_phone = asyncio.ensure_future(self._to_phone(relayed, upstream_reader))
        relayed.tasks = [to_pc, to_phone]
        try:
            await asyncio.wait({to_pc, to_phone}, return_when=asyncio.FIRST_COMPLETED)
            if to_phone.done() and not to_phone.cancelled():
                # The PC's side ended (a closing answer): what it sent is already sent, then TLS's
                # close_notify, then the socket closes cleanly.
                with contextlib.suppress(Exception):
                    with contextlib.suppress(ssl.SSLError):
                        relayed.tls.unwrap()
                    await asyncio.wait_for(self._send(relayed), CLOSE_SECONDS)
                    await asyncio.wait_for(relayed.socket.close(), CLOSE_SECONDS)
        finally:
            for task in (to_pc, to_phone):
                task.cancel()
            await asyncio.gather(to_pc, to_phone, return_exceptions=True)

    async def _to_pc(self, relayed: Relayed, upstream: asyncio.StreamWriter) -> None:
        """The phone's bytes to the phone app, as they come: each piece decrypted, written and drained
        before the next frame is read (backpressure), nothing buffered whole."""
        try:
            while True:
                while True:
                    try:
                        data = relayed.tls.read(CHUNK)
                    except ssl.SSLWantReadError:
                        break
                    if not data:
                        return
                    relayed.last = self.clock()
                    upstream.write(data)
                    await upstream.drain()
                await self._send(relayed)  # A TLS answer of its own (a key update), if any.
                message = await relayed.socket.recv()
                if not isinstance(message, bytes):
                    return
                relayed.incoming.write(message)
        except (OSError, ssl.SSLError, ConnectionError, websockets.ConnectionClosed):
            return

    async def _to_phone(self, relayed: Relayed, reader: asyncio.StreamReader) -> None:
        """The phone app's answer to the phone, as it's written, each piece sent before the next read."""
        try:
            while True:
                data = await reader.read(CHUNK)
                if not data:
                    return
                relayed.last = self.clock()
                relayed.tls.write(data)
                await self._send(relayed)
        except (OSError, ssl.SSLError, ConnectionError, websockets.ConnectionClosed):
            return

    # ---- the PC's Remote tab ----------------------------------------------------------
    def desktop_view(self) -> dict[str, Any]:
        why = self.gate()
        enabled = self.enabled
        if not enabled:
            state, shown = "off", None
        elif why is not None:
            state, shown = "paused", why
        elif self.online:
            state, shown = "on", None
        elif self.why in {"unreachable", "refused", "keys"}:
            state, shown = "paused", self.why
        else:
            state, shown = "connecting", None
        with self.remote.lock:
            devices = list(self.remote.data["devices"].values())
        settings = self.settings
        settings.ensure()
        return {
            "available": self.supported and self.keys is not None and account_live(),
            "enabled": enabled,
            "state": state,
            "why_not": shown,
            "account": bool(foldmate_account.device()),  # Signed in: nothing to enter by hand.
            "managed": bool(foldmate_account.relay()) and not settings.host,  # The account knows the relay; the hand-entered details stay for one's own.
            "host": settings.host,
            "pc": settings.pc,
            "token_set": bool(settings.token),  # Never the token itself.
            "connected": sorted({r.near.device for r in self.connections}),
            "permitted": sum(1 for d in devices if self.permitted(d)),
        }

    def configure(self, data: Any) -> None:
        """POST /api/remote/relay/settings: "host", "pc" and "token", each checked; "" clears one; a
        token left out keeps the saved one (the page never sees it again)."""
        if (
            not isinstance(data, dict)
            or not data
            or not set(data) <= {"host", "pc", "token"}
            or not all(isinstance(v, str) for v in data.values())
        ):
            raise StateError("Enter the relay's address, this computer's account ID and its token")
        settings = self.settings
        settings.ensure()
        host, pc, token = settings.host, settings.pc, settings.token
        if "host" in data:
            host = relay_host(data["host"]) if data["host"].strip() else None
        if "pc" in data:
            pc = pc_id(data["pc"]) if data["pc"].strip() else None
        if "token" in data:
            token = device_token(data["token"]) if data["token"].strip() else None
        settings.save(host, pc, token)


def beside(
    remote: RemoteStore, link: Any, listener: Any, *, store: Any, lan: Any
) -> RelayLink | None:
    """The link's relay door, with the same Wi-Fi door's keys (one certificate per phone serves both) and
    its settings beside them (relay-link.dpapi by lan-link.dpapi). None where there's no Wi-Fi door."""
    keys = getattr(lan, "keys", None)
    if not isinstance(keys, LanKeys):
        return None
    settings = RelaySettings(keys.path.with_name("relay-link.dpapi"))
    return RelayLink(remote, link, listener, keys, settings=settings, store=store)


def install(app: Any, relay: RelayLink, *, device: Callable[..., dict[str, Any]]) -> None:
    """The phone's route, on the private link's phone app (and so through both doors too)."""

    @app.get("/api/link/relay")
    async def relay_view(request: Request) -> dict[str, Any]:
        found = device(request)
        await relay.ready_keys()
        return relay.phone_view(found)


def install_desktop(app: Any, relay: RelayLink, *, authorize: Any, body: Any) -> None:
    """The Remote tab's switch, settings and state (launcher-authenticated PC session only)."""

    @app.get("/api/remote/relay")
    async def relay_desktop(request: Request) -> dict[str, Any]:
        authorize(request)
        return relay.desktop_view()

    @app.post("/api/remote/relay")
    async def relay_switch(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if set(data) != {"enabled"} or type(data["enabled"]) is not bool:
            raise HTTPException(400, "Choose the account connection on or off")
        if data["enabled"]:
            lockdown.refuse("phone")  # Local-only lockdown: nothing connects to the relay.
            if relay.gate() == "unsupported":
                raise i18n.error(
                    StateError,
                    "remote.relay_unsupported",
                    "The account connection isn't available on this computer.",
                )
        relay.set_enabled(data["enabled"])
        if data["enabled"]:
            relay.wake()
        else:
            await relay.stop()
        return relay.desktop_view()

    @app.post("/api/remote/relay/settings")
    async def relay_settings(request: Request) -> dict[str, Any]:
        authorize(request)
        relay.configure(await body(request))
        await relay.restart()  # The old settings' sockets close; the watcher uses the new ones.
        return relay.desktop_view()

