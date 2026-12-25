"""OpenCode Zen's route out of the coder container (DESIGN-ZEN-EGRESS.md, sections 3.2 and 3.4). The
container's worker (config/coder/worker.py) turns OpenCode's one CONNECT to opencode.ai:443 into
private/tunnel_* calls on the stdio channel. This module carries the bytes to Zen by one of two
routes, chosen per project and fixed when the worker starts. There is no fallback between them:

- Tor (the default): the private web service's relay (app/cloud/relay.py, /admin/cloud/tunnel/*)
  opens the connection over Tor. This PC connects to loopback only, through
  cloud_transport.relay_client(), and never resolves or connects to Zen itself.
- Direct: a checked public address of opencode.ai, connected from this PC (opencode.ai then sees
  this PC's address).

Checked here, on both routes, and nothing more:
- the target is opencode.ai:443 (isolated_coder.WorkerChannel checks it first);
- the first bytes are one cleartext TLS ClientHello whose server name is exactly opencode.ai, with
  no Encrypted ClientHello (read, never decrypted; nothing is connected before it passes);
- on the Direct route, every address the name resolves to is public, and the connection goes to
  one of those; on the Tor route, the relay checks the name's target itself;
- lockdown is checked before anything is resolved or sent, before connecting, and at each send and
  receive, and turning it on closes every socket (lockdown.on_change);
- the limits: 4 tunnels, 120 s with no bytes, 1800 s lifetime, 64 MiB each way per tunnel and
  512 MiB per session, and 30 s for a ClientHello.

Bytes pass unchanged, both ways. TLS stays end to end between OpenCode and Zen, so this PC never
sees the content or the keys. Nothing is logged, and no refusal names a host, an address or a
byte count.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import re
import secrets
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import anyio
import httpx

from bot_shell import cloud_transport, code_local, lockdown
from bot_shell.store import StateError

HOST = "opencode.ai"
PORT = 443
ROUTES = ("tor", "direct")
DEFAULT_ROUTE = "direct"  # The owner, 2026-10-31, replacing the lead's 2026-10-22 decision: Direct by default, Tor by choice.
ZEN_PROVIDER = {"kind": "zen"}  # cloud_transport.RELAY_NEEDED["zen"]: the relay version it needs.
MAX_TUNNELS = 4  # One worker's. A fifth is answered "no free slot"; it is never queued.
IDLE_SECONDS = 120  # With no bytes either way.
LIFETIME_SECONDS = 1800  # OpenCode's own timeouts (opencode_host.configuration) run this long.
CONNECT_SECONDS = 10
HELLO_SECONDS = 30  # From open to a complete ClientHello.
RECORD_MAX = 16384  # A TLS record's payload: the ClientHello must be one record.
PIECE = 32 * 1024  # One read from the upstream, and one channel chunk (isolated_coder.CHUNK).
RECEIVE_SECONDS = 20  # The host's long poll for the worker's receive call.
PER_TUNNEL = 64 * 1024 * 1024  # Bytes each way, through one tunnel.
PER_SESSION = 512 * 1024 * 1024  # Bytes both ways, through one worker's tunnels.
ID = re.compile(r"[0-9a-f]{32}")

# Fixed, plain words. Never a host, an address, a byte count or the bytes themselves.
NOT_TLS = "Only a TLS connection to opencode.ai is allowed here."
NOT_OPENCODE = "This connection doesn't name opencode.ai, so it was refused."
TOO_LARGE = "That first message is too large for a TLS connection to opencode.ai."
LATE = "No connection to opencode.ai was started in time."
LIMIT = "This connection reached its size limit and was closed."
TIME = "This connection reached its time limit and was closed."
GONE = "This connection is closed."
UNRESOLVED = "opencode.ai couldn't be found."
PRIVATE = "opencode.ai doesn't resolve to public addresses only, so nothing was connected."
UNREACHABLE = "opencode.ai couldn't be reached."
TOR_SERVICE = "The private web service that reaches OpenCode Zen over Tor isn't running."
OUTDATED = "The private web service is older than OpenCode Zen needs. Rebuild the app image first."
BUSY = "The private web service has no free connection for OpenCode Zen now. Try again soon."
TOR_TIMEOUT = "OpenCode Zen didn't answer in time over Tor."
TOR_UNREACHABLE = "OpenCode Zen couldn't be reached over Tor."
# The Code tab's Local only (code_local.py), apart from lockdown: nothing more reaches Zen.
LOCAL_ONLY = "Local only is on in the Code tab, so OpenCode Zen is paused. Nothing was sent."


def refuse_local() -> None:
    if code_local.active():
        raise TunnelRefused(LOCAL_ONLY)

# The relay's fixed codes, as the words above (a code it doesn't know is the service's fault).
RELAY_WORDS = {
    "busy": BUSY,
    "unreachable": TOR_UNREACHABLE,
    "timeout": TOR_TIMEOUT,
    "gone": GONE,
    "limit": LIMIT,
}


class TunnelRefused(StateError):
    """A refusal, with one of the words above."""

    code = "zen_tunnel"


class _Fields:
    """Bounds-checked reads over bytes; any short read is a ValueError."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.data):
            raise ValueError("short")
        part = self.data[self.at : self.at + size]
        self.at += size
        return part

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size), "big")

    @property
    def done(self) -> bool:
        return self.at == len(self.data)


def first_record(data: bytes) -> bytes | None:
    """The first TLS record in ``data`` once it is complete (None while it is still arriving).
    Anything that is not a handshake record of TLS 1.0 to 1.3 framing, or is too large, is
    refused at once, before anything is read further."""
    if data and data[0] != 0x16:
        raise TunnelRefused(NOT_TLS)
    if len(data) >= 3 and (data[1] != 0x03 or not 1 <= data[2] <= 4):
        raise TunnelRefused(NOT_TLS)
    if len(data) < 5:
        return None
    size = int.from_bytes(data[3:5], "big")
    if size > RECORD_MAX:
        raise TunnelRefused(TOO_LARGE)
    if len(data) < 5 + size:
        return None
    return data[: 5 + size]


def check_hello(record: bytes) -> None:
    """The ClientHello's cleartext fields: exactly one server name, and it is opencode.ai. An
    Encrypted ClientHello (its outer name could differ) and a repeated extension are refused.
    Read only; no key or secret is derived from it."""
    try:
        fields = _Fields(record[5:])
        if fields.number(1) != 1 or fields.number(3) != len(fields.data) - 4:
            raise ValueError("not a ClientHello")
        fields.take(2 + 32)  # legacy_version and random
        fields.take(fields.number(1))  # session id
        fields.take(fields.number(2))  # cipher suites
        fields.take(fields.number(1))  # compression methods
        extensions = _Fields(fields.take(fields.number(2)))
        if not fields.done:
            raise ValueError("trailing bytes")
        kinds: list[int] = []
        names: list[_Fields] = []
        while not extensions.done:
            kind = extensions.number(2)
            if kind in kinds or kind == 0xFE0D:  # A repeat, or an Encrypted ClientHello.
                raise ValueError("refused extension")
            kinds.append(kind)
            value = _Fields(extensions.take(extensions.number(2)))
            if kind == 0:
                names.append(value)
        if len(names) != 1:
            raise ValueError("server name count")
        listed = _Fields(names[0].take(names[0].number(2)))
        if not names[0].done:
            raise ValueError("server name list")
        entries: list[tuple[int, bytes]] = []
        while not listed.done:
            kind = listed.number(1)
            entries.append((kind, listed.take(listed.number(2))))
        if entries != [(0, HOST.encode("ascii"))]:
            raise ValueError("server name")
    except ValueError:
        raise TunnelRefused(NOT_OPENCODE) from None


class DirectUpstream:
    """This PC's connection to one checked address of opencode.ai:443: plain TCP, and TLS is
    OpenCode's own (end to end)."""

    def __init__(self, reader: asyncio.StreamReader, writer: Any) -> None:
        self.reader = reader
        self.writer = writer

    async def write(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def read(self) -> tuple[bytes, bool]:
        """(bytes, ended): nothing yet is (b"", False); the end, or a failed read, is ended."""
        try:
            chunk = await asyncio.wait_for(self.reader.read(PIECE), RECEIVE_SECONDS)
        except TimeoutError:
            return b"", False
        except OSError:
            return b"", True
        return chunk, not chunk

    def close(self) -> None:
        self.writer.close()


async def connect_direct() -> DirectUpstream:
    """A plain TCP connection to one checked public address of opencode.ai:443. Every address
    the name resolves to must be public, and the connection goes to a checked one only (each in
    turn: cloud_transport.attempts), so a rebinding answer can't point it at this PC or the LAN. No
    TLS here: the bytes are OpenCode's."""
    lockdown.refuse("cloud")  # Before anything is resolved.
    try:
        found = await asyncio.wait_for(
            anyio.getaddrinfo(HOST, PORT, type=socket.SOCK_STREAM), CONNECT_SECONDS
        )
    except (OSError, TimeoutError):
        raise TunnelRefused(UNRESOLVED) from None
    addresses = cloud_transport.in_turns(found)
    if not addresses or not all(cloud_transport.public(address) for address in addresses):
        raise TunnelRefused(PRIVATE)
    for address, wait in cloud_transport.attempts(addresses, CONNECT_SECONDS):
        lockdown.refuse("cloud")  # Again, before each: the lookup or the last one can take a while.
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(address, PORT), wait)
        except (OSError, TimeoutError):
            continue
        cloud_transport.answered(address, addresses[0])
        return DirectUpstream(reader, writer)
    raise TunnelRefused(UNREACHABLE)


async def relay_call(name: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """One tunnel request to this PC's relay on loopback (app/cloud/relay.py), with its capability.
    Its refusals become TunnelRefused with the fixed words above; lockdown raises as it always
    does, before anything is sent. ``payload`` None sends no body at all (open reads no field)."""
    transport = cloud_transport.Transport()
    try:
        async with cloud_transport.relay_client() as client:
            token = await transport.capability(client, ZEN_PROVIDER)
            body = {} if payload is None else {"json": payload}
            response = await client.post(
                transport.relay + "/admin/cloud/tunnel/" + name,
                headers={"Origin": transport.relay, "X-Cloud-Capability": token},
                **body,
            )
    except cloud_transport.Failure as exc:
        raise TunnelRefused(OUTDATED if exc.kind == "relay_outdated" else TOR_SERVICE) from None
    except lockdown.LockdownError:
        raise
    except httpx.TimeoutException:
        raise TunnelRefused(TOR_TIMEOUT) from None
    except (httpx.HTTPError, OSError, ValueError):
        raise TunnelRefused(TOR_SERVICE) from None
    if response.status_code != 200:
        try:
            code = response.json().get("code")
        except (ValueError, AttributeError):
            code = None
        words = RELAY_WORDS.get(code) if isinstance(code, str) else None
        raise TunnelRefused(words or TOR_SERVICE)
    try:
        answer = response.json()
    except ValueError:
        raise TunnelRefused(TOR_SERVICE) from None
    if not isinstance(answer, dict):
        raise TunnelRefused(TOR_SERVICE)
    return answer


_closing: set[asyncio.Task[None]] = set()  # Holds the relay's close calls until they finish.


async def _relay_close(identifier: str) -> None:
    # Nothing is logged: a failed close leaves the relay's own reaper to end the tunnel.
    with contextlib.suppress(Exception):
        await relay_call("close", {"id": identifier})


class RelayUpstream:
    """The relay's tunnel to OpenCode Zen over Tor. Each call is one request to loopback."""

    def __init__(self, identifier: str) -> None:
        self.identifier = identifier

    async def write(self, data: bytes) -> None:
        await relay_call("send", {"id": self.identifier, "data": base64.b64encode(data).decode()})

    async def read(self) -> tuple[bytes, bool]:
        """(bytes, ended), as DirectUpstream.read: the relay waits up to the long poll."""
        answer = await relay_call("receive", {"id": self.identifier})
        try:
            chunk = base64.b64decode(answer.get("data", ""), validate=True)
        except (TypeError, ValueError):
            raise TunnelRefused(TOR_SERVICE) from None
        ended = answer.get("eof")
        if type(ended) is not bool or len(chunk) > PIECE:
            raise TunnelRefused(TOR_SERVICE)
        return chunk, ended

    def close(self) -> None:
        """Lockdown sends nothing, so under it the relay's reaper ends the tunnel instead."""
        if lockdown.active():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(_relay_close(self.identifier))
        _closing.add(task)
        task.add_done_callback(_closing.discard)


async def connect_tor() -> RelayUpstream:
    """The Tor route: the relay opens OpenCode Zen's connection over Tor. Called only after the
    ClientHello passed its check, so nothing is opened for a refused one. No direct connection is
    made when this fails: the tunnel's error is the answer."""
    lockdown.refuse("cloud")
    answer = await relay_call("open")
    identifier = answer.get("id")
    if not isinstance(identifier, str) or not ID.fullmatch(identifier):
        raise TunnelRefused(TOR_SERVICE)
    return RelayUpstream(identifier)


@dataclass
class _Stream:
    started: float
    touched: float
    hello: bytearray = field(default_factory=bytearray)
    upstream: DirectUpstream | RelayUpstream | None = None
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    up: int = 0
    down: int = 0


class Tunnel:
    """One worker's tunnels: at most MAX_TUNNELS, each to opencode.ai:443 by one route, and the
    session's byte total. Made when the worker starts (with its route fixed) and shut down when it
    ends."""

    def __init__(
        self, route: str = DEFAULT_ROUTE, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        if route not in ROUTES:
            raise StateError("OpenCode Zen's route is Tor or direct.")
        self.route = route
        self.clock = clock
        self.streams: dict[str, _Stream] = {}
        self.total = 0
        self.remove: Callable[[], None] | None = None  # Listening to lockdown from the first open.
        self.remove_local: Callable[[], None] | None = None  # And to the Code tab's Local only.
        self.closed = False

    def _on_lockdown(self, on: bool) -> None:
        if on:  # Every socket closes at once; nothing new is sent (lockdown.refuse).
            for identifier in list(self.streams):
                self.close(identifier)

    def open(self) -> str | None:
        """A new tunnel's id, or None when all MAX_TUNNELS are in use."""
        lockdown.refuse("cloud")
        refuse_local()
        if self.closed:
            raise StateError("This worker's OpenCode Zen tunnels are closed")
        self.sweep()
        if len(self.streams) >= MAX_TUNNELS:
            return None
        if self.remove is None:
            self.remove = lockdown.on_change(self._on_lockdown)
        if self.remove_local is None:
            self.remove_local = code_local.on_change(self._on_lockdown)  # Closes alike.
        identifier = secrets.token_hex(16)
        now = self.clock()
        self.streams[identifier] = _Stream(started=now, touched=now)
        return identifier

    def sweep(self) -> None:
        now = self.clock()
        for identifier, stream in list(self.streams.items()):
            if now - stream.touched > IDLE_SECONDS or now - stream.started > LIFETIME_SECONDS:
                self.close(identifier)

    def close(self, identifier: str) -> None:
        """Idempotent, and allowed under lockdown: closing never sends anything to Zen."""
        stream = self.streams.pop(identifier, None)
        if stream is not None and stream.upstream is not None:
            stream.upstream.close()

    def shutdown(self) -> None:
        """The worker is ending: every tunnel closes, and no more are opened."""
        self.closed = True
        for identifier in list(self.streams):
            self.close(identifier)
        if self.remove is not None:
            self.remove()
            self.remove = None
        if self.remove_local is not None:
            self.remove_local()
            self.remove_local = None

    def stream(self, identifier: str) -> _Stream:
        if not isinstance(identifier, str) or not ID.fullmatch(identifier):
            raise TunnelRefused(GONE)
        stream = self.streams.get(identifier)
        if stream is None:
            raise TunnelRefused(GONE)
        return stream

    def live(self, identifier: str) -> _Stream:
        stream = self.stream(identifier)
        now = self.clock()
        if now - stream.started > LIFETIME_SECONDS or now - stream.touched > IDLE_SECONDS:
            self.close(identifier)
            raise TunnelRefused(TIME)
        return stream

    async def send(self, identifier: str, data: bytes) -> None:
        """OpenCode's bytes to opencode.ai. The first record opens the connection, after the
        check; a refusal closes the tunnel."""
        lockdown.refuse("cloud")
        if code_local.active():
            self.close(identifier)
            raise TunnelRefused(LOCAL_ONLY)
        stream = self.live(identifier)
        if stream.up + len(data) > PER_TUNNEL or self.total + len(data) > PER_SESSION:
            self.close(identifier)
            raise TunnelRefused(LIMIT)
        async with stream.lock:
            stream.up += len(data)
            self.total += len(data)
            stream.touched = self.clock()
            try:
                await self._send(identifier, stream, data)
            except (TunnelRefused, lockdown.LockdownError):
                self.close(identifier)
                raise
            except OSError:
                self.close(identifier)
                raise TunnelRefused(UNREACHABLE) from None

    async def _send(self, identifier: str, stream: _Stream, data: bytes) -> None:
        if stream.upstream is None:
            if self.clock() - stream.started > HELLO_SECONDS:
                raise TunnelRefused(LATE)
            stream.hello.extend(data)
            record = first_record(bytes(stream.hello))
            if record is None:
                return  # Still arriving: nothing is connected before the whole record is here.
            check_hello(record)
            upstream = await (connect_tor() if self.route == "tor" else connect_direct())
            # Lockdown, or a close, may have come while it connected: nothing is written then.
            if self.streams.get(identifier) is not stream:
                upstream.close()
                raise TunnelRefused(GONE)
            try:
                lockdown.refuse("cloud")
                refuse_local()
            except (lockdown.LockdownError, TunnelRefused):
                upstream.close()
                raise
            stream.upstream = upstream
            stream.ready.set()
            data = bytes(stream.hello)
            stream.hello.clear()
        await stream.upstream.write(data)

    async def receive(self, identifier: str) -> tuple[bytes, bool]:
        """The next bytes from opencode.ai, or (b"", False) after the host's wait, or
        (b"", True) once it has ended (or was closed for idleness)."""
        lockdown.refuse("cloud")
        if code_local.active():
            self.close(identifier)
            raise TunnelRefused(LOCAL_ONLY)
        stream = self.stream(identifier)
        now = self.clock()
        if now - stream.started > LIFETIME_SECONDS:
            self.close(identifier)
            raise TunnelRefused(TIME)
        if now - stream.touched > IDLE_SECONDS:
            self.close(identifier)
            return b"", True
        if stream.upstream is None:
            if now - stream.started > HELLO_SECONDS:
                self.close(identifier)
                raise TunnelRefused(LATE)
            try:
                await asyncio.wait_for(stream.ready.wait(), RECEIVE_SECONDS)
            except TimeoutError:
                return b"", False
        lockdown.refuse("cloud")  # Again: the wait can be long.
        if identifier not in self.streams or stream.upstream is None:
            return b"", True
        try:
            chunk, ended = await stream.upstream.read()
        except (TunnelRefused, lockdown.LockdownError):
            self.close(identifier)
            raise
        if ended:
            self.close(identifier)
            return b"", True
        if not chunk:
            return b"", False
        try:
            lockdown.refuse("cloud")  # Lockdown may have come on during the read: nothing returns.
            refuse_local()
        except (lockdown.LockdownError, TunnelRefused):
            self.close(identifier)
            raise
        if stream.down + len(chunk) > PER_TUNNEL or self.total + len(chunk) > PER_SESSION:
            self.close(identifier)
            raise TunnelRefused(LIMIT)
        stream.down += len(chunk)
        self.total += len(chunk)
        stream.touched = self.clock()
        return chunk, False
