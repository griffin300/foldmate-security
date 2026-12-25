"""The relay door (RELAY, 1.1.59; RELAY-WIRE-2026-11-23.md drafts 1 and 2): a paired phone away from home
reaches this PC through the person's Foldmate relay, end to end encrypted with the same Wi-Fi link's own
mutual TLS, and nothing else.

* Off by default and dormant: with the defaults nothing connects anywhere (no socket, no resolve), no
  settings file is made, and the phone hears "off".
* Through the reference relay (relay-server/relay.py, in this process), over both phone legs: the
  WebSocket fallback and HTTP/2 CONNECT (iOS's), several tunnels on one HTTP/2 connection. The phone's
  inner TLS reaches the private link's phone app, Host and Origin https://<pc id>.pc.relay.foldmate.
* Refused before any byte reaches the listener: no certificate, a self-made one, another CA's, one this
  PC's CA made but never recorded, a revoked device's, "relay" permission off, lockdown on, no token.
* Revoke closes live relay connections at once; lockdown and the startup lock close everything.
* The relay saw only TLS records: TLS 1.3, every record well formed, application data only after the
  hellos, and none of the requests, cookies or answers in what it piped. Its logs are counts only.
* GET /api/link/relay has /api/link/lan's shape and five why_not words; the PC's token never leaves it.
* The screen routes answer 402 "needs_plus" on the relay door only (relay_link.plus is False for now).
* Reconnect with jittered backoff 1, 2, 4 ... 60 s; a missing pong reconnects.

Real TLS on 127.0.0.1 only (a test CA for the relay's own certificate, the PC's own CA inside); Tor is
faked; synthetic profiles only. The reference relay's folder sits beside this tree (round12/relay-server,
or FOLDMATE_RELAY_SERVER); without it these tests skip."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import hashlib
import importlib.util
import ipaddress
import json
import logging
import os
import queue
import selectors
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient

from bot_shell import lockdown, locks, relay_link, remote_web
from bot_shell.relay_link import RelayLink, RelaySettings
from bot_shell.remote_access import LINK_CONCURRENCY, Gateway, RemoteStore
from bot_shell.web import ORIGIN
from tests.security.test_desktop_control import unlock
from tests.security.test_lan_link_543 import (
    DER,
    PASSWORD,
    SPKI,
    LanPhone,
    Network,
    keep_pair,
    make_lan,
    settle,
)
from tests.security.test_private_link_listener import (
    ADDRESS,
    FakeLink,
    OnionPhone,
    free_port,
    turn_on,
)
from tests.security.test_remote_access import ALL, build
from tests.security.test_remote_keepalive_532 import send

ROOT = Path(__file__).resolve().parents[2]
SERVER = Path(os.environ.get("FOLDMATE_RELAY_SERVER") or ROOT.parents[1] / "relay-server")
PC = "pc1"
DOOR = f"{PC}.pc.relay.foldmate"
PC_TOKEN = "pc-token-" + "a" * 40
PHONE_TOKEN = "phone-token-" + "b" * 40
STRANGER_TOKEN = "stranger-phone-" + "c" * 40
PC2_TOKEN = "pc2-token-" + "d" * 40
REVOKED_TOKEN = "revoked-phone-" + "e" * 40
EXPIRED_TOKEN = "expired-phone-" + "f" * 40
AT_ONCE = 2.0
RELAYED = (*ALL, "relay")

@pytest.fixture(autouse=True)
def account_dev(monkeypatch):
    """1.1.59: the account connection is hidden until accounts are live; these tests use the development switch."""
    monkeypatch.setenv("FOLDMATE_ACCOUNT_DEV", "1")



def relay_module():
    """The reference relay, loaded from its folder (h2 from its own venv when this one has none)."""
    if not (SERVER / "relay.py").is_file():
        pytest.skip("The reference relay's folder isn't beside this tree")
    if "foldmate_relay" in sys.modules:
        return sys.modules["foldmate_relay"]
    try:
        import h2  # noqa: F401
    except ImportError:
        site = SERVER / ".venv" / "Lib" / "site-packages"
        if site.is_dir():
            sys.path.append(str(site))  # Last: this venv's own packages come first.
    spec = importlib.util.spec_from_file_location("foldmate_relay", SERVER / "relay.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["foldmate_relay"] = module
    spec.loader.exec_module(module)
    return module


# ---- the relay leg's own TLS: a test CA and the relay's certificate for 127.0.0.1 -------------
def relay_certificates(folder: Path) -> tuple[Path, Path, bytes]:
    now = datetime.datetime.now(datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Relay test CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "relay.test")]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    folder.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = folder / "relay-cert.pem", folder / "relay-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path, ca.public_bytes(serialization.Encoding.PEM)


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Counted(logging.Handler):
    """The relay's log lines, as written."""

    def __init__(self) -> None:
        super().__init__(logging.INFO)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


class RelayServer:
    """The reference relay on 127.0.0.1:0, in its own thread and event loop."""

    def __init__(self, folder: Path, caps: dict | None = None, account_server: dict | None = None) -> None:
        module = relay_module()
        cert, key, self.ca = relay_certificates(folder)
        self.config = {
            "listen": {"host": "127.0.0.1", "port": 0},
            "tls": {"cert": str(cert), "key": str(key)},
            "accounts": {
                "owner": {
                    "budget_bytes": None,
                    "devices": {
                        PC: {"kind": "pc", "token_sha256": digest(PC_TOKEN)},
                        "phone1": {"kind": "phone", "token_sha256": digest(PHONE_TOKEN)},
                        "phone-revoked": {
                            "kind": "phone",
                            "token_sha256": digest(REVOKED_TOKEN),
                            "revoked": True,
                        },
                        "phone-expired": {
                            "kind": "phone",
                            "token_sha256": digest(EXPIRED_TOKEN),
                            "expires": time.time() - 60,
                        },
                    },
                },
                "someone": {
                    "devices": {
                        "pc2": {"kind": "pc", "token_sha256": digest(PC2_TOKEN)},
                        "phone2": {"kind": "phone", "token_sha256": digest(STRANGER_TOKEN)},
                    }
                },
            },
            "caps": caps or {},
        }
        if account_server is not None:  # Accounts from the account server (1.1.77) in place of the config's.
            self.config |= {"account_server": account_server, "accounts": {}}
        self.relay = module.Relay(self.config)
        self.piped: list[tuple[str, str, bytes]] = []
        self.relay.tap = lambda pc, way, data: self.piped.append((pc, way, bytes(data)))
        self.log = Counted()
        logging.getLogger("foldmate.relay").addHandler(self.log)
        logging.getLogger("foldmate.relay").setLevel(logging.INFO)
        self.loop = asyncio.new_event_loop()
        started: queue.Queue = queue.Queue()

        def run() -> None:
            asyncio.set_event_loop(self.loop)
            try:
                started.put(self.loop.run_until_complete(self.relay.start()))
            except BaseException as exc:  # Surfaced to the test below.
                started.put(exc)
                return
            self.loop.run_forever()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        found = started.get(timeout=10)
        if isinstance(found, BaseException):
            raise found
        self.port = int(found)

    @property
    def host(self) -> str:
        return f"127.0.0.1:{self.port}"

    def client(self, alpn: list[str] | None = None) -> ssl.SSLContext:
        context = ssl.create_default_context(cadata=self.ca.decode())
        if alpn:
            context.set_alpn_protocols(alpn)
        return context

    def connected(self) -> bool:
        return PC in self.relay.pcs

    def close(self) -> None:
        with contextlib.suppress(Exception):
            asyncio.run_coroutine_threadsafe(self.relay.stop(), self.loop).result(5)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        logging.getLogger("foldmate.relay").removeHandler(self.log)


@pytest.fixture
def server(tmp_path):
    made = RelayServer(tmp_path / "relay-tls")
    yield made
    made.close()


# ---- the PC: the private link (Tor faked), its same Wi-Fi door and its relay door ----------------
def relay_wired(tmp_path, monkeypatch, trust=None):
    link = FakeLink()
    listener = Gateway(
        free_port(), options={"limit_concurrency": LINK_CONCURRENCY, "timeout_keep_alive": 30}
    )
    network = Network()
    made: dict = {}
    real = remote_web.install_desktop

    def with_doors(*args, **kwargs):
        made["lan"] = make_lan(args[1], link, listener, args[4], tmp_path, network)
        made["relay"] = RelayLink(
            args[1],
            link,
            listener,
            made["lan"].keys,
            settings=RelaySettings(
                tmp_path / "relay-link.dpapi",
                protect=lambda data: b"K" + data[::-1],
                unprotect=lambda data: data[1:][::-1],
            ),
            store=args[4].store,
            trust=trust or relay_link.trusted,
            supported=True,
        )
        return real(
            *args,
            **(
                kwargs
                | {"link": link, "link_gateway": listener, "lan": made["lan"], "relay": made["relay"]}
            ),
        )

    monkeypatch.setattr(remote_web, "install_desktop", with_doors)
    h = build(tmp_path)
    h.link, h.listener, h.lan, h.relay, h.network = link, listener, made["lan"], made["relay"], network
    h.tmp = tmp_path
    h.forwards = 0
    real_forward = h.relay._forward

    async def counted(relayed):
        h.forwards += 1  # A loopback connection to the listener is about to be opened.
        return await real_forward(relayed)

    h.relay._forward = counted
    return h


@pytest.fixture
def relayed(tmp_path, monkeypatch, server):
    return relay_wired(tmp_path, monkeypatch, trust=server.client)


def relay_on(client, headers, server, *, token=PC_TOKEN) -> dict:
    saved = client.post(
        "/api/remote/relay/settings",
        json={"host": server.host, "pc": PC, "token": token},
        headers=headers,
    )
    assert saved.status_code == 200, saved.text
    view = client.post("/api/remote/relay", json={"enabled": True}, headers=headers)
    assert view.status_code == 200, view.text
    return view.json()


def ready(client, h, server) -> dict:
    """The PC unlocked, the private link on, the account connection on and online at the relay."""
    headers = unlock(client)
    turn_on(client, headers)
    relay_on(client, headers, server)
    assert settle(lambda: h.relay.online and server.connected(), 10), h.relay.desktop_view()
    return headers


def requests(h) -> int:
    return h.listener.server.server_state.total_requests


# ---- the phone's legs to the relay (the test's side: socketpairs are the phone's own) ---------------
def pipe_pair() -> tuple[socket.socket, socket.socket]:
    mine, theirs = socket.socketpair()
    mine.settimeout(10)
    return mine, theirs


class Clients:
    """One background event loop for the test's own WebSocket clients (the phone's fallback leg, a PC's
    stand-in). websockets' asyncio client, as the PC's door uses: its sync client reads and writes one
    TLS socket from two threads, which loses a request now and then on Windows (seen here: the relay
    got none of its bytes), so it isn't used."""

    loop: asyncio.AbstractEventLoop | None = None
    tasks: ClassVar[set] = set()

    @classmethod
    def run(cls, coroutine, timeout: float = 30.0):
        if cls.loop is None:
            cls.loop = asyncio.new_event_loop()
            threading.Thread(target=cls.loop.run_forever, daemon=True).start()
        return asyncio.run_coroutine_threadsafe(coroutine, cls.loop).result(timeout)


def ws_connect(url, headers, server, *, limit=2**20):
    from websockets.asyncio.client import connect

    async def opened():
        return await connect(
            url,
            ssl=server.client(),
            additional_headers=headers,
            proxy=None,
            compression=None,
            user_agent_header=None,
            open_timeout=15,
            max_size=limit,
        )

    return Clients.run(opened())


def ws_leg(server, pc=PC, token=PHONE_TOKEN) -> socket.socket:
    """The phone's WebSocket fallback, bridged to a socket: binary frames of raw bytes."""
    ws = ws_connect(
        f"wss://{server.host}/v1/phone/connect/{pc}", {"Foldmate-Relay-Token": token}, server
    )
    mine, theirs = pipe_pair()
    theirs.setblocking(False)

    async def bridge() -> None:
        loop = asyncio.get_running_loop()

        async def down() -> None:
            try:
                async for message in ws:
                    await loop.sock_sendall(theirs, message)
            except Exception:  # noqa: S110 -- its end is the socket's end
                pass
            with contextlib.suppress(OSError):
                theirs.shutdown(socket.SHUT_WR)

        async def up() -> None:
            try:
                while data := await loop.sock_recv(theirs, 65536):
                    await ws.send(data)
            except Exception:  # noqa: S110
                pass
            with contextlib.suppress(Exception):
                await ws.close()

        for task in (asyncio.ensure_future(down()), asyncio.ensure_future(up())):
            Clients.tasks.add(task)
            task.add_done_callback(Clients.tasks.discard)

    Clients.run(bridge())
    return mine


class H2Phone:
    """The phone's HTTP/2 connection to the relay, as iOS's relay hop makes it: TLS with ALPN h2, then
    one CONNECT per tunnel (several on one connection), each bridged to a socket. One thread owns the TLS
    socket and the HTTP/2 state; the test asks it for tunnels through a queue."""

    def __init__(self, server, token=PHONE_TOKEN) -> None:
        relay_module()
        import h2.config
        import h2.connection
        import h2.events

        self.events = h2.events
        self.token = token
        raw = socket.create_connection(("127.0.0.1", server.port), timeout=10)
        self.tls = server.client(["h2"]).wrap_socket(raw, server_hostname="127.0.0.1")
        assert self.tls.selected_alpn_protocol() == "h2"
        self.conn = h2.connection.H2Connection(
            h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
        )
        self.conn.initiate_connection()
        self.tls.sendall(self.conn.data_to_send())
        self.asked: queue.Queue = queue.Queue()
        self.pings = 0  # PINGs the relay sent (it should ask none of the phone).
        self.tunnels: dict[int, dict] = {}
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def tunnel(self, authority=f"{DOOR}:443", token=None) -> tuple[int, socket.socket | None]:
        state = {"done": threading.Event(), "status": None, "authority": authority}
        state["token"] = self.token if token is None else token
        self.asked.put(state)
        assert state["done"].wait(20), "no answer to CONNECT"
        return state["status"], state.get("mine")

    def get(self, path: str, token=None) -> tuple[int, bytes]:
        """An ordinary GET on the same connection (the relay's check route), answered whole."""
        state = {"done": threading.Event(), "status": None, "path": path, "body": b""}
        state["token"] = self.token if token is None else token
        self.asked.put(state)
        assert state["done"].wait(20), "no answer to GET"
        return state["status"], state["body"]

    def run(self) -> None:
        selector = selectors.DefaultSelector()
        self.tls.setblocking(False)
        selector.register(self.tls, selectors.EVENT_READ, None)
        try:
            while not self.closed.is_set():
                while not self.asked.empty():
                    state = self.asked.get()
                    stream = self.conn.get_next_available_stream_id()
                    if "path" in state:
                        headers = [
                            (":method", "GET"),
                            (":scheme", "https"),
                            (":authority", "127.0.0.1"),
                            (":path", state["path"]),
                        ]
                    else:
                        headers = [(":method", "CONNECT"), (":authority", state["authority"])]
                    if state["token"]:
                        headers.append(("foldmate-relay-token", state["token"]))
                    self.conn.send_headers(stream, headers, end_stream="path" in state)
                    state["out"] = b""
                    self.tunnels[stream] = state
                ready = [key for key, _ in selector.select(0.02)]
                if self.tls.pending() or any(key.fileobj is self.tls for key in ready):
                    try:
                        data = self.tls.recv(65536)
                    except (ssl.SSLWantReadError, BlockingIOError):
                        data = None
                    if data == b"":
                        return
                    if data:
                        for event in self.conn.receive_data(data):
                            self.event(event, selector)
                for key in ready:
                    if key.fileobj is not self.tls:
                        stream = key.data
                        try:
                            data = key.fileobj.recv(65536)
                        except BlockingIOError:
                            data = None
                        except OSError:
                            data = b""
                        state = self.tunnels.get(stream)
                        if state is None:
                            continue
                        if data == b"":
                            selector.unregister(key.fileobj)
                            with contextlib.suppress(Exception):
                                self.conn.end_stream(stream)
                        elif data:
                            state["out"] += data
                for stream, state in self.tunnels.items():
                    while state.get("out"):
                        room = min(
                            self.conn.local_flow_control_window(stream),
                            self.conn.max_outbound_frame_size,
                        )
                        if room <= 0:
                            break
                        self.conn.send_data(stream, state["out"][:room])
                        state["out"] = state["out"][room:]
                if data := self.conn.data_to_send():
                    self.tls.setblocking(True)
                    self.tls.sendall(data)
                    self.tls.setblocking(False)
        except (OSError, ssl.SSLError):
            return
        finally:
            self.closed.set()
            for state in self.tunnels.values():
                state["done"].set()
                if "theirs" in state:
                    with contextlib.suppress(OSError):
                        state["theirs"].close()

    def event(self, event, selector) -> None:
        events = self.events
        state = self.tunnels.get(getattr(event, "stream_id", None))
        if isinstance(event, events.ResponseReceived) and state is not None:
            state["status"] = int(dict(event.headers)[":status"])
            if "path" in state:
                return  # A GET: done with its body.
            if state["status"] == 200:
                mine, theirs = pipe_pair()
                theirs.setblocking(False)
                state["mine"], state["theirs"] = mine, theirs
                selector.register(theirs, selectors.EVENT_READ, event.stream_id)
            state["done"].set()
        elif isinstance(event, events.DataReceived) and state is not None:
            if "path" in state:
                state["body"] += event.data
            if "theirs" in state:
                state["theirs"].setblocking(True)
                with contextlib.suppress(OSError):
                    state["theirs"].sendall(event.data)
                state["theirs"].setblocking(False)
            self.conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
        elif isinstance(event, events.PingReceived):
            self.pings += 1
        elif isinstance(event, events.StreamEnded | events.StreamReset) and state is not None:
            state["done"].set()
            if "theirs" in state:
                with contextlib.suppress(OSError):
                    state["theirs"].shutdown(socket.SHUT_WR)

    def close(self) -> None:
        self.closed.set()
        self.thread.join(5)
        with contextlib.suppress(OSError):
            self.tls.close()


def inner_tls(sock: socket.socket, files) -> ssl.SSLSocket:
    """The phone's own TLS on the piped bytes: SNI <pc id>.pc.relay.foldmate, its client certificate,
    the PC's server key pinned (checked by the caller)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # The phone pins the server's SPKI instead.
    if files:
        context.load_cert_chain(*files)
    return context.wrap_socket(sock, server_hostname=DOOR)


def pinned(sock: ssl.SSLSocket) -> str:
    return hashlib.sha256(
        x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
        .public_key()
        .public_bytes(DER, SPKI)
    ).hexdigest()


def through(server, phone, leg="ws", files=None, h2=None) -> ssl.SSLSocket:
    raw = ws_leg(server) if leg == "ws" else h2_tunnel(h2)
    sock = inner_tls(raw, files or phone.files)
    assert pinned(sock) == phone.answer["spki_sha256"]  # The phone's pin holds.
    return sock


def h2_tunnel(h2) -> socket.socket:
    status, sock = h2.tunnel()
    assert status == 200, status
    return sock


def get(sock, phone, path="/api/session", host=DOOR, **kwargs):
    return send(sock, "GET", path, host=host, cookie=phone.cookie, **kwargs)


def ended_within(sock, seconds: float) -> bool:
    sock.settimeout(seconds)
    try:
        data = sock.recv(1)
    except TimeoutError:
        return False
    except OSError:
        return True
    assert data == b"", data
    return True


def never_reaches_the_listener(h, server, files) -> None:
    """Through the relay, a handshake with ``files`` (or none) and a request: no answer, no loopback
    connection opened, and the phone app saw no request."""
    before, forwards = requests(h), h.forwards
    raw = ws_leg(server)
    try:
        sock = inner_tls(raw, files)
    except (OSError, ssl.SSLError):
        pass  # Refused inside the handshake.
    else:
        with contextlib.suppress(OSError):
            sock.sendall(f"GET /api/session HTTP/1.1\r\nHost: {DOOR}\r\n\r\n".encode())
        assert ended_within(sock, AT_ONCE * 2)
        sock.close()
    time.sleep(0.2)
    assert h.forwards == forwards and requests(h) == before and h.relay.peers == {}


def made_certificate(h, phone, issuer_key, subject, *, days=30, start=None):
    now = datetime.datetime.now(datetime.UTC)
    begin = start or now - datetime.timedelta(minutes=5)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(h.lan.keys.ca.subject)
        .public_key(phone.key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(begin)
        .not_valid_after(begin + datetime.timedelta(days=days))
        .sign(issuer_key, hashes.SHA256())
    )


def records(data: bytes) -> list[tuple[int, int]]:
    """TLS records, (content type, length) each; the bytes must be exactly a sequence of them."""
    found, at = [], 0
    while at < len(data):
        assert at + 5 <= len(data), "a cut record header"
        kind, version, length = data[at], int.from_bytes(data[at + 1 : at + 3]), int.from_bytes(data[at + 3 : at + 5])
        assert kind in (20, 21, 22, 23), kind
        assert version in (0x0301, 0x0303), hex(version)
        assert length <= 2**14 + 256, length
        found.append((kind, length))
        at += 5 + length
    assert at == len(data)
    return found


@pytest.fixture(autouse=True)
def lockdown_off():
    lockdown._active = False
    yield
    lockdown._active = False


# ---- off by default ------------------------------------------------------------------------------
def test_with_the_defaults_nothing_is_contacted(tmp_path, monkeypatch):
    """No switch, no host, no token anywhere: the host runs with the private link on, its doors
    built, and not one socket connects, nothing resolves, no settings file is made."""
    tried: list = []
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
    real_create = asyncio.base_events.BaseEventLoop.create_connection
    real_resolve = socket.getaddrinfo

    def connect(self, address):
        tried.append(("connect", address))
        return real_connect(self, address)

    def connect_ex(self, address):
        tried.append(("connect_ex", address))
        return real_connect_ex(self, address)

    async def create_connection(self, *args, **kwargs):
        tried.append(("create_connection", args[1:3], kwargs.get("host")))
        return await real_create(self, *args, **kwargs)

    def resolve(host, *args, **kwargs):
        tried.append(("getaddrinfo", host))
        return real_resolve(host, *args, **kwargs)

    async def dial(*args, **kwargs):
        tried.append(("websockets.connect", args))
        raise AssertionError("the relay was dialled")

    h = relay_wired(tmp_path, monkeypatch)
    assert h.relay.settings.host is None and h.relay.settings.token is None
    assert "relay_enabled" not in RemoteStore.fresh()
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(asyncio.base_events.BaseEventLoop, "create_connection", create_connection)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(relay_link.websockets, "connect", dial)
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        view = client.get("/api/remote/relay", headers=headers).json()
        assert view["available"] and not view["enabled"] and view["state"] == "off"
        assert view["host"] is None and view["pc"] is None and view["token_set"] is False
        phone = LanPhone(client, h, headers, caps=RELAYED)
        seen = phone.onion.get("/api/link/relay").json()
        assert seen["available"] is False and seen["why_not"] == "off"
        assert seen["host"] is None and seen["pc"] is None and seen["spki_sha256"] is None
        time.sleep(4 * relay_link.TICK_SECONDS)
        # The switch on with nothing set: still nothing dialled ("no_account").
        on = client.post("/api/remote/relay", json={"enabled": True}, headers=headers).json()
        assert on["state"] == "paused" and on["why_not"] == "setup"
        assert phone.onion.get("/api/link/relay").json()["why_not"] == "no_account"
        time.sleep(4 * relay_link.TICK_SECONDS)
        client.post("/api/remote/relay", json={"enabled": False}, headers=headers)
        # A host set and the switch off: nothing either.
        client.post(
            "/api/remote/relay/settings",
            json={"host": "relay.example.com", "pc": PC, "token": PC_TOKEN},
            headers=headers,
        )
        time.sleep(4 * relay_link.TICK_SECONDS)
    loopback = {"127.0.0.1", "::1", "localhost"}

    def outward(item) -> bool:
        if item[0] == "websockets.connect":
            return True
        where = item[1]
        host = where[0] if isinstance(where, tuple | list) and where else where
        if item[0] == "create_connection":
            host = item[2] or (where[0] if where else None)
        return host not in loopback  # Loopback: the host's own listeners and its event loops.

    assert [item for item in tried if outward(item)] == [], tried
    assert not (tmp_path / "relay-link.dpapi").exists() or h.relay.settings.host == "relay.example.com"
    assert h.relay.control is None and h.relay.connections == set()


def test_settings_are_checked_kept_protected_and_never_shown(tmp_path):
    settings = RelaySettings(tmp_path / "relay-link.dpapi", protect=lambda d: b"P" + d[::-1], unprotect=lambda d: d[1:][::-1])
    assert not settings.complete and not (tmp_path / "relay-link.dpapi").exists()
    for good, kept in [
        ("relay.example.com", "relay.example.com"),
        ("wss://Relay.Example.com/", "relay.example.com"),
        ("https://relay.example.com:8443", "relay.example.com:8443"),
        ("127.0.0.1:9443", "127.0.0.1:9443"),
        ("relay.example.com:443", "relay.example.com"),
    ]:
        assert relay_link.relay_host(good) == kept
    for bad in [
        "",
        "relay",
        "http://relay.example.com",
        "relay.example.com/path",
        "user@relay.example.com",
        "relay.example.com:0",
        "relay.example.com:99999",
        "[::1]:443",
        "pc1.pc.relay.foldmate",
        "relay.foldmate",
        "256.1.1.1",
        None,
    ]:
        with pytest.raises(Exception):  # noqa: B017 (a StateError each)
            relay_link.relay_host(bad)
    for bad in ["", "PC_1", "-pc", "a" * 64, "pc.one"]:
        with pytest.raises(Exception):  # noqa: B017
            relay_link.pc_id(bad)
    for bad in ["short", "has space " + "x" * 20, "x" * 513]:
        with pytest.raises(Exception):  # noqa: B017
            relay_link.device_token(bad)
    settings.save("relay.example.com", PC, PC_TOKEN)
    raw = (tmp_path / "relay-link.dpapi").read_bytes()
    assert PC_TOKEN.encode() not in raw and raw.startswith(b"P")  # Through protect, as DPAPI.
    again = RelaySettings(tmp_path / "relay-link.dpapi", protect=lambda d: b"P" + d[::-1], unprotect=lambda d: d[1:][::-1])
    assert again.complete and again.token == PC_TOKEN
    assert PC_TOKEN not in repr(again) and "example" not in repr(again)
    (tmp_path / "relay-link.dpapi").write_bytes(b"garbage")
    broken = RelaySettings(tmp_path / "relay-link.dpapi", protect=lambda d: d, unprotect=lambda d: d)
    assert not broken.complete and (tmp_path / "relay-link.dpapi.unreadable").exists()


# ---- through the reference relay ------------------------------------------------------------------
@pytest.mark.parametrize("leg", ["ws", "h2"])
def test_a_phone_reaches_the_phone_app_through_the_relay(relayed, server, leg):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        # One certificate serves both doors: enrolled with "relay" alone, the same Wi-Fi switch off.
        assert not h.lan.enabled
        phone.enroll()
        seen = phone.onion.get("/api/link/relay").json()
        assert set(seen) == {"available", "why_not", "host", "pc", "spki_sha256", "generation", "enrolled", "expires", "renew"}
        assert seen["available"] is True and seen["why_not"] is None
        assert seen["host"] == server.host and seen["pc"] == PC
        lan_view = phone.onion.get("/api/link/lan").json()
        assert seen["spki_sha256"] == phone.answer["spki_sha256"] == h.lan.keys.pin
        assert seen["generation"] == h.lan.keys.generation and seen["enrolled"] is True
        assert seen["expires"] == lan_view["expires"] and seen["renew"] is False
        assert PC_TOKEN not in json.dumps(seen)  # The PC's token never goes to a phone.
        h2 = H2Phone(server) if leg == "h2" else None
        try:
            socks = [through(server, phone, leg, h2=h2) for _ in range(2 if leg == "h2" else 1)]
            for sock in socks:
                assert sock.version() == "TLSv1.3"
                status, _, body = get(sock, phone)
                assert status == 200, body
                assert json.loads(body)["device"]["id"] == phone.device
            view = client.get("/api/remote/relay", headers=headers).json()
            assert view["state"] == "on" and view["connected"] == [phone.device]
            assert view["token_set"] is True and PC_TOKEN not in json.dumps(view)
            assert len(h.relay.peers) == len(socks)
            # The door's own Origin on a POST (the phone app's same-origin rule).
            status, _, body = send(
                socks[0],
                "POST",
                "/api/pair/cancel",
                host=DOOR,
                cookie=phone.cookie,
                headers={"Origin": f"https://{DOOR}", "X-CSRF-Token": phone.onion.csrf},
                body={},
            )
            assert status == 200, body  # (Its answer closes the connection: no session.)
            for sock in socks:
                sock.close()
        finally:
            if h2 is not None:
                h2.close()
        assert settle(lambda: not h.relay.connections, 5)
    lines = server.log.lines
    assert any(line.startswith("pc connected pc=pc1") for line in lines)
    assert any(line.startswith(f"stream opened pc=pc1 leg={leg}") for line in lines)
    assert any(line.startswith(f"stream closed pc=pc1 leg={leg} up=") for line in lines)
    words = " ".join(lines)
    for secret in ("127.0.0.1", PC_TOKEN, PHONE_TOKEN, "phone1", phone.device, DOOR):
        assert secret not in words, secret  # Counts only: no address, token, phone or SNI.


def test_the_relay_sees_only_tls_records(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        phone.enroll()
        server.piped.clear()
        sock = through(server, phone)
        status, _, body = get(sock, phone)
        assert status == 200
        sock.close()
        assert settle(lambda: not h.relay.connections, 5)
    up = b"".join(data for _, way, data in server.piped if way == "up")
    down = b"".join(data for _, way, data in server.piped if way == "down")
    assert up and down
    sent, answered = records(up), records(down)
    assert sent[0][0] == 22 and answered[0][0] == 22  # The hellos...
    # ...then, TLS 1.3, every record is application data (a compatibility change_cipher_spec aside).
    assert {kind for kind, _ in sent[1:]} <= {20, 23} and {kind for kind, _ in answered[1:]} <= {20, 23}
    cookie = phone.cookie.split("=", 1)[1].encode()
    for plain in (b"/api/session", b"HTTP/1.1", cookie, phone.device.encode(), body[:40], b"Foldmate device"):
        assert plain not in up and plain not in down, plain


# ---- refused before any byte reaches the listener -----------------------------------------------
def test_without_this_devices_current_certificate_nothing_reaches_the_listener(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        phone.enroll()
        sock = through(server, phone)
        assert get(sock, phone)[0] == 200  # The real one works...
        sock.close()
        assert settle(lambda: not h.relay.connections, 5)
        # ...and these never reach the listener: no certificate at all;
        never_reaches_the_listener(h, server, None)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, phone.device)])
        # one the phone signed itself, in this PC's CA's name;
        rogue = ec.generate_private_key(ec.SECP256R1())
        never_reaches_the_listener(h, server, keep_pair(h.tmp, made_certificate(h, phone, rogue, name), phone.key))
        # one this PC's CA signed but never recorded for the device (an unenrolled copy);
        other = h.lan.keys.issue(phone.device, phone.key.public_key().public_bytes(DER, SPKI))
        never_reaches_the_listener(h, server, keep_pair(h.tmp, other, phone.key))
        # and the CA's for another device's name.
        stranger = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "f" * 16)])
        never_reaches_the_listener(
            h, server, keep_pair(h.tmp, made_certificate(h, phone, h.lan.keys.ca_key, stranger), phone.key)
        )
        assert h.relay._failing("phone1") is False  # Four failures: under the cap.
        sock = through(server, phone)
        assert get(sock, phone)[0] == 200  # The real one still works.
        sock.close()


def test_an_unenrolled_phone_is_refused(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        seen = phone.onion.get("/api/link/relay").json()
        assert seen["available"] is False and seen["why_not"] == "not_enrolled" and seen["enrolled"] is False
        assert seen["spki_sha256"] == h.lan.keys.pin and seen["renew"] is True  # Where to enroll for.
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, phone.device)])
        made = made_certificate(h, phone, h.lan.keys.ca_key, name)  # The CA's, but no record.
        never_reaches_the_listener(h, server, keep_pair(h.tmp, made, phone.key))


@pytest.mark.parametrize("ending", ["revoked", "permission_off"])
def test_a_revoked_phone_or_one_without_relay_is_refused(relayed, server, ending):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        phone.enroll()
        if ending == "revoked":
            client.post(f"/api/remote/devices/{phone.device}/revoke", json={}, headers=headers)
        else:
            answer = client.post(
                f"/api/remote/devices/{phone.device}",
                json={"bots": [h.bot], "capabilities": ALL},
                headers=headers,
            )
            assert answer.status_code == 200, answer.text
            assert phone.onion.get("/api/link/relay").json()["why_not"] == "not_permitted"
        never_reaches_the_listener(h, server, phone.files)


def test_a_phone_paired_without_relay_is_refused_and_cant_enroll_for_it(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        plain = LanPhone(client, h, headers, name="No relay phone", caps=ALL)
        seen = plain.onion.get("/api/link/relay").json()
        assert seen == seen | {"available": False, "why_not": "not_permitted", "host": None, "pc": None, "spki_sha256": None}
        refused = plain.onion.post("/api/link/lan/enroll", {"public_key": plain.spki()})
        assert refused.status_code == 409 and refused.json()["code"] == "lan_off"  # LAN off, no relay.
        assert client.get("/api/remote/relay", headers=headers).json()["permitted"] == 0


def test_lockdown_refuses_to_start_and_closes_every_socket(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        phone.enroll()
        sock = through(server, phone)
        assert get(sock, phone)[0] == 200
        try:
            assert client.post("/api/lockdown", json={"on": True}, headers=headers).status_code == 200
            assert ended_within(sock, AT_ONCE)
            sock.close()
            assert settle(lambda: not server.connected(), AT_ONCE)  # The control socket closed.
            assert h.relay.control is None and h.relay.connections == set() and h.relay.peers == {}
            view = client.get("/api/remote/relay", headers=headers).json()
            assert view["state"] == "paused" and view["why_not"] == "lockdown"
            refused = client.post("/api/remote/relay", json={"enabled": True}, headers=headers)
            assert refused.status_code >= 400
            with pytest.raises(relay_link.RelayError):  # The dial itself refuses too.
                client.portal.call(h.relay._dial, relay_link.CONTROL_PATH, 4096)
            h.relay.link_wanted = True  # Even with the link wanted, the gate holds.
            client.portal.call(h.relay.wake)
            time.sleep(4 * relay_link.TICK_SECONDS)
            assert not server.connected() and h.relay.controller is None
            from websockets.exceptions import InvalidStatus

            with pytest.raises(InvalidStatus) as caught:  # The relay: the PC isn't connected.
                ws_leg(server)
            assert caught.value.response.status_code == 404
            assert h.forwards == 1
        finally:
            client.post("/api/lockdown", json={"on": False}, headers=headers)


def test_without_a_token_nothing_connects_and_nothing_reaches_the_listener(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        phone.enroll()
        cleared = client.post("/api/remote/relay/settings", json={"token": ""}, headers=headers)
        assert cleared.status_code == 200 and cleared.json()["why_not"] == "setup"
        assert cleared.json()["token_set"] is False
        assert settle(lambda: not server.connected(), AT_ONCE)
        assert phone.onion.get("/api/link/relay").json()["why_not"] == "no_account"
        time.sleep(4 * relay_link.TICK_SECONDS)
        assert not server.connected()
        from websockets.exceptions import InvalidStatus

        with pytest.raises(InvalidStatus):
            ws_leg(server)
        assert h.forwards == 0 and h.relay.peers == {}
        # A wrong token: the relay refuses the control socket (401) and the Remote tab says so.
        client.post("/api/remote/relay/settings", json={"token": "wrong-" + "z" * 30}, headers=headers)
        assert settle(lambda: h.relay.desktop_view()["why_not"] == "refused", 5)
        assert not server.connected() and h.forwards == 0


def test_the_relay_answers_its_refusals(relayed, server):
    """The phone's leg: 403 without a known token or for another account's PC, 404 for a PC not
    connected; HTTP/2 CONNECT the same."""
    from websockets.exceptions import InvalidStatus

    for pc, token, status in [
        (PC, "not-a-token-" + "x" * 20, 403),
        (PC, STRANGER_TOKEN, 403),
        ("pc2", PHONE_TOKEN, 403),
        (PC, PHONE_TOKEN, 404),  # Not connected: no PC here.
    ]:
        with pytest.raises(InvalidStatus) as caught:
            ws_leg(server, pc=pc, token=token)
        assert caught.value.response.status_code == status, (pc, status)
    h2 = H2Phone(server)
    try:
        assert h2.tunnel(token="")[0] == 403
        assert h2.tunnel(token=STRANGER_TOKEN)[0] == 403
        assert h2.tunnel()[0] == 404
        assert h2.tunnel(authority="pc1.example.com:443")[0] == 403
    finally:
        h2.close()


def test_connect_without_the_phones_token_is_refused_before_the_pc_hears_of_it(relayed, server):
    """HTTP/2 CONNECT without Foldmate-Relay-Token, or with a wrong one (h2 decodes it from HPACK):
    403, and nothing reaches the PC: no "open" on its control socket, no data socket, no byte piped,
    nothing at the listener. The relay logs the refusal's count only, never a token."""
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        ready(client, h, server)
        opened: list = []
        real_open = h.relay._open
        h.relay._open = lambda stream, phone, *kept: (opened.append(stream), real_open(stream, phone, *kept))[1]
        server.piped.clear()
        h2 = H2Phone(server)
        try:
            for token in ("", "wrong-token-" + "w" * 30, PC_TOKEN):  # A PC's token isn't a phone's.
                status, sock = h2.tunnel(token=token)
                assert status == 403 and sock is None, token
            assert h2.tunnel()[0] == 200  # The same connection, the phone's own token: through.
        finally:
            h2.close()
        time.sleep(0.3)
        assert len(opened) == 1  # Only the good one was announced.
        refused = [line for line in server.log.lines if line.startswith("stream refused")]
        assert refused == ["stream refused pc=pc1 status=403"] * 3
        words = " ".join(server.log.lines)
        assert "wrong-token" not in words and PC_TOKEN not in words and PHONE_TOKEN not in words


def test_the_relay_speaks_tls_1_3_only_with_h2_first(server):
    """iOS's relay hop fails a TLS 1.2 relay (-9816): the reference relay offers 1.3 only, ALPN h2."""
    raw = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    tls = server.client(["h2", "http/1.1"]).wrap_socket(raw, server_hostname="127.0.0.1")
    assert tls.version() == "TLSv1.3" and tls.selected_alpn_protocol() == "h2"
    tls.close()
    old = server.client(["h2"])
    old.maximum_version = ssl.TLSVersion.TLSv1_2
    raw = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    with pytest.raises(ssl.SSLError):
        old.wrap_socket(raw, server_hostname="127.0.0.1")
    raw.close()
    assert server.relay.context().minimum_version == ssl.TLSVersion.TLSv1_3


def check_http1(server, pc, token) -> tuple[int, dict]:
    """GET /v1/phone/check over HTTP/1.1 (plain HTTPS, outside any tunnel)."""
    raw = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    tls = server.client(["http/1.1"]).wrap_socket(raw, server_hostname="127.0.0.1")
    extra = {"Foldmate-Relay-Token": token} if token else {}
    try:
        status, _, body = send(tls, "GET", f"/v1/phone/check?pc={pc}", host=server.host, headers=extra)
    finally:
        tls.close()
    return status, json.loads(body)


def check_h2(h2, pc, token) -> tuple[int, dict]:
    status, body = h2.get(f"/v1/phone/check?pc={pc}", token=token)
    return status, json.loads(body)


@pytest.mark.parametrize("leg", ["http1", "h2"])
def test_the_phones_check_route_answers_each_code(tmp_path, leg):
    """Draft 2, item 9: iOS shows a refused CONNECT as -1004 (as a relay that's down), so the phone asks
    the relay plainly first. Each code; per-token rate limiting; another account's PC answers 403 the
    same online or not (and a PC that doesn't exist too); the log keeps counts and codes only."""
    server = RelayServer(tmp_path / "tls")
    h2 = H2Phone(server) if leg == "h2" else None
    ask = (lambda pc, token: check_h2(h2, pc, token)) if h2 else (lambda pc, token: check_http1(server, pc, token))
    try:
        assert ask(PC, PHONE_TOKEN) == (200, {"ok": True, "pc": "offline"})
        mine = ws_connect(f"wss://{server.host}/v1/pc/control", {"Authorization": f"Bearer {PC_TOKEN}"}, server)
        assert settle(server.connected, 5)
        assert ask(PC, PHONE_TOKEN) == (200, {"ok": True, "pc": "online"})
        assert ask(PC, "") == (401, {"code": "token_missing"})
        assert ask(PC, "unknown-token-" + "u" * 30) == (401, {"code": "token_invalid"})
        assert ask(PC, REVOKED_TOKEN) == (401, {"code": "token_invalid"})  # Revoked reads as invalid.
        assert ask(PC, EXPIRED_TOKEN) == (401, {"code": "token_expired"})
        assert ask(PC, PC_TOKEN) == (401, {"code": "token_invalid"})  # A PC's token isn't a phone's.
        # Not yours: the same answer, whether that PC is offline, online, or doesn't exist.
        offline = ask("pc2", PHONE_TOKEN)
        theirs = ws_connect(f"wss://{server.host}/v1/pc/control", {"Authorization": f"Bearer {PC2_TOKEN}"}, server)
        assert settle(lambda: "pc2" in server.relay.pcs, 5)
        online = ask("pc2", PHONE_TOKEN)
        assert offline == online == (403, {"code": "not_your_pc"})
        assert ask("pc9", STRANGER_TOKEN) == ask("pc1", STRANGER_TOKEN) == (403, {"code": "not_your_pc"})
        assert ask("PC_1!", STRANGER_TOKEN)[0] == 403
        # Per token: a few a minute, then slow_down; another token isn't held back.
        answers = [ask(PC, PHONE_TOKEN)[0] for _ in range(8)]
        assert 429 in answers and answers.index(429) <= 6
        assert ask(PC, PHONE_TOKEN) == (429, {"code": "slow_down"})
        assert ask(PC, STRANGER_TOKEN) == (403, {"code": "not_your_pc"})
        for control in (mine, theirs):
            Clients.run(control.close())
    finally:
        if h2 is not None:
            h2.close()
        server.close()
    checks = [line for line in server.log.lines if line.startswith("phone check")]
    assert len(checks) >= 15 and all(line.split()[2].startswith("status=") for line in checks)
    words = " ".join(checks)
    for secret in (PHONE_TOKEN, STRANGER_TOKEN, REVOKED_TOKEN, EXPIRED_TOKEN, PC_TOKEN, "pc2", "pc9", "127.0.0.1"):
        assert secret not in words, secret


def test_an_idle_phone_http2_connection_is_kept_and_never_pinged(tmp_path):
    """Draft 2: iOS freezes the app seconds after it leaves the screen, so the relay keeps an idle phone
    HTTP/2 connection (300 s by default, at least 180) and never needs a PING answered. Scaled to 1.5 s:
    still open after a second idle, kept by traffic, closed only once idle past its time."""
    assert relay_module().CAPS["h2_idle_seconds"] >= 180
    server = RelayServer(tmp_path / "tls", caps={"h2_idle_seconds": 1.5})
    h2 = H2Phone(server)
    try:
        time.sleep(1.0)
        assert not h2.closed.is_set()
        assert check_h2(h2, PC, PHONE_TOKEN)[0] == 200  # Its own traffic: the idle time starts again.
        time.sleep(1.0)
        assert not h2.closed.is_set()
        assert h2.closed.wait(4)  # Idle past its time with no tunnel: closed by the relay.
        assert h2.pings == 0
    finally:
        h2.close()
        server.close()


def test_the_relay_answers_504_when_the_pc_doesnt_accept(tmp_path):
    server = RelayServer(tmp_path / "tls", caps={"accept_seconds": 0.5})
    try:
        from websockets.exceptions import InvalidStatus

        control = ws_connect(
            f"wss://{server.host}/v1/pc/control", {"Authorization": f"Bearer {PC_TOKEN}"}, server
        )
        assert settle(server.connected, 5)
        with pytest.raises(InvalidStatus) as caught:
            ws_leg(server)
        assert caught.value.response.status_code == 504
        opened = json.loads(Clients.run(asyncio.wait_for(control.recv(), 2)))
        assert opened["t"] == "open" and relay_link.STREAM.fullmatch(opened["stream"])
        assert opened["phone"] == "phone1"
        Clients.run(control.send(json.dumps({"t": "ping"})))
        assert json.loads(Clients.run(asyncio.wait_for(control.recv(), 2))) == {"t": "pong"}
        Clients.run(control.close())
    finally:
        server.close()


# ---- endings --------------------------------------------------------------------------------------
def test_revoke_closes_live_relay_connections_at_once(relayed, server, monkeypatch):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        other = LanPhone(client, h, headers, name="Other phone", caps=RELAYED)
        phone.enroll()
        other.enroll()
        socks = [through(server, phone) for _ in range(2)]
        theirs = through(server, other)
        for sock in socks:
            assert get(sock, phone)[0] == 200
        assert get(theirs, other)[0] == 200
        view = client.get("/api/remote/relay", headers=headers).json()
        assert view["connected"] == sorted([phone.device, other.device])
        # One more, its TLS up but no request yet: the listener holds nothing of it to close (a revoke's
        # Gateway.close_device closes kept-alive connections), so only the relay door's own on_revoke can.
        fresh = through(server, phone)
        assert settle(lambda: len(h.relay.peers) == 4, AT_ONCE)
        # The watcher's sweep paused (its next tick is half a minute away): only on_revoke can close them.
        monkeypatch.setattr(relay_link, "TICK_SECONDS", 30.0)
        time.sleep(2 * 0.5)
        client.post(f"/api/remote/devices/{phone.device}/revoke", json={}, headers=headers)
        for sock in (*socks, fresh):
            assert ended_within(sock, 1.0)  # At once (on_revoke), not at the next sweep.
            sock.close()
        assert not ended_within(theirs, 0.6)  # Someone else's stays.
        assert get(theirs, other)[0] == 200
        assert client.get("/api/remote/relay", headers=headers).json()["connected"] == [other.device]
        theirs.close()


@pytest.mark.parametrize("ending", ["startup_lock", "switch_off", "exit", "link_off", "reenroll"])
def test_other_endings_close_its_relay_connections(relayed, server, ending):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        phone.enroll()
        first = phone.files
        sock = through(server, phone)
        assert get(sock, phone)[0] == 200
        if ending == "startup_lock":
            locks.set_password(h.store, PASSWORD)
            locks.set_startup(h.store, True)
        elif ending == "switch_off":
            assert client.post("/api/remote/relay", json={"enabled": False}, headers=headers).json()["state"] == "off"
        elif ending == "exit":
            client.portal.call(remote_web.stop_private_link, h.app)  # Lock & stop, Exit.
        elif ending == "link_off":
            client.post("/api/remote/private-link", json={"action": "off"}, headers=headers)
        else:
            phone.key = ec.generate_private_key(ec.SECP256R1())
            phone.enroll()
        assert ended_within(sock, AT_ONCE), ending
        sock.close()
        if ending == "reenroll":
            never_reaches_the_listener(h, server, first)
            sock = through(server, phone)  # The new certificate works.
            assert get(sock, phone)[0] == 200
            sock.close()
            return
        assert settle(lambda: not server.connected(), AT_ONCE)
        assert h.relay.control is None and h.relay.connections == set()
        if ending == "startup_lock":
            assert h.relay.desktop_view()["why_not"] == "app_locked"
            locks.VIEWS[h.store].open_app(PASSWORD)
            assert settle(lambda: h.relay.online and server.connected(), 10)


def test_enrolling_through_the_relay_door_itself_is_refused(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        phone.enroll()
        sock = through(server, phone)
        key = ec.generate_private_key(ec.SECP256R1())
        status, _, body = send(
            sock,
            "POST",
            "/api/link/lan/enroll",
            host=DOOR,
            cookie=phone.cookie,
            headers={"Origin": f"https://{DOOR}", "X-CSRF-Token": phone.onion.csrf},
            body={"public_key": base64.b64encode(key.public_key().public_bytes(DER, SPKI)).decode()},
        )
        assert status == 409 and json.loads(body)["code"] == "use_link"
        sock.close()


# ---- the boundary ---------------------------------------------------------------------------------
def test_only_the_relay_doors_connections_are_its_door(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        other = LanPhone(client, h, headers, name="Other phone", caps=RELAYED)
        phone.enroll()
        # Through Tor (any connection not the door's), the relay door's Host and Origin are refused.
        crossed = OnionPhone(client, h.app, host=DOOR)
        crossed.http.cookies.set("lb_remote", phone.cookie.split("=", 1)[1])
        assert crossed.get("/api/session").status_code == 403
        for origin in (f"https://{DOOR}", f"https://{DOOR}:443"):
            tor = phone.onion.post("/api/pair/cancel", {}, headers={"Origin": origin})
            assert tor.status_code == 403, origin
        checks = [
            ("GET", ADDRESS, phone.cookie, None, 403),  # The onion's Host through the relay door.
            ("GET", f"{DOOR}:443", phone.cookie, None, 200),
            ("GET", DOOR, other.cookie, None, 401),  # Another device's session on this certificate.
            ("POST", DOOR, phone.cookie, f"http://{ADDRESS}", 403),  # The onion's Origin.
            ("POST", DOOR, phone.cookie, f"https://{DOOR}:8443", 403),
            ("POST", DOOR, phone.cookie, f"https://{DOOR}", 200),
            ("POST", DOOR, phone.cookie, f"https://{DOOR}:443", 200),  # iOS's, with the port.
        ]
        for method, host, cookie, origin, expected in checks:
            sock = through(server, phone)
            extra = {"Origin": origin, "X-CSRF-Token": phone.onion.csrf} if origin else None
            status, _, body = send(
                sock, method, "/api/pair/cancel" if method == "POST" else "/api/session",
                host=host, cookie=cookie, headers=extra, body={} if method == "POST" else None,
            )  # fmt: skip
            assert status == expected, (method, host, origin, body)
            sock.close()
        # The same Wi-Fi door's Origin rule is its own: never the relay door's name.
        assert h.relay.origins(lan_link_near(h)) == {"https://x", "https://x:443"}


def lan_link_near(h):
    from bot_shell.lan_link import Near

    return Near("0" * 16, "a" * 64, "x")


def test_the_screen_through_the_relay_needs_plus(relayed, server, monkeypatch):
    """Draft 2: on the relay door only, every screen route answers 402 needs_plus; relay_link.plus is
    the one place entitlements will be read, and says no for now."""
    assert relay_link.plus() is False
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=(*RELAYED, "screen", "screen_control"))
        phone.enroll()
        for path in ("/api/screen/state", "/api/screen/frame", "/api/screen/audio"):
            sock = through(server, phone)
            status, _, body = get(sock, phone, path)
            assert status == 402 and json.loads(body)["code"] == "needs_plus", (path, body)
            sock.close()
        sock = through(server, phone)
        status, _, body = send(
            sock,
            "POST",
            "/api/screen/control",
            host=DOOR,
            cookie=phone.cookie,
            headers={"Origin": f"https://{DOOR}", "X-CSRF-Token": phone.onion.csrf},
            body={},
        )
        assert status == 402 and json.loads(body)["code"] == "needs_plus"
        sock.close()
        sock = through(server, phone)
        assert get(sock, phone)[0] == 200  # Everything else works.
        assert phone.onion.get("/api/screen/state").status_code != 402  # Tor: as before.
        monkeypatch.setattr(relay_link, "plus", lambda: True)
        assert get(sock, phone, "/api/screen/state")[0] != 402  # With Plus, the route itself answers.
        sock.close()


def test_the_phone_views_why_not_words(relayed, server):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = unlock(client)
        turn_on(client, headers)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        words = lambda: phone.onion.get("/api/link/relay").json()["why_not"]  # noqa: E731
        assert words() == "off"
        client.post("/api/remote/relay", json={"enabled": True}, headers=headers)
        assert words() == "no_account"
        relay_on(client, headers, server)
        assert words() == "not_enrolled"
        phone.enroll()
        assert words() is None
        lockdown._active = True
        try:
            assert words() == "lockdown"
        finally:
            lockdown._active = False
        assert set(relay_link.PHONE_WHY.values()) | {"not_permitted", "not_enrolled"} == {
            "off",
            "lockdown",
            "not_permitted",
            "no_account",
            "not_enrolled",
        }


# ---- caps --------------------------------------------------------------------------------------------
def test_caps_refuse_before_the_listener(relayed, server, monkeypatch):
    h = relayed
    with TestClient(h.app, base_url=ORIGIN) as client:
        headers = ready(client, h, server)
        phone = LanPhone(client, h, headers, caps=RELAYED)
        phone.enroll()
        monkeypatch.setattr(relay_link, "DEVICE_CONNECTIONS", 2)
        socks = [through(server, phone) for _ in range(2)]
        for sock in socks:
            assert get(sock, phone)[0] == 200
        forwards = h.forwards
        raw = ws_leg(server)
        sock = inner_tls(raw, phone.files)  # The handshake passes; the cap holds after it.
        assert ended_within(sock, AT_ONCE) and h.forwards == forwards
        for sock in socks:
            sock.close()
    assert relay_link.DEVICE_CONNECTIONS == 2  # (monkeypatched; draft 2's are below)
    monkeypatch.undo()
    assert (relay_link.DEVICE_CONNECTIONS, relay_link.TOTAL_CONNECTIONS, relay_link.DEVICE_OPENS) == (12, 16, 60)


def test_the_relays_own_caps(tmp_path):
    module = relay_module()
    assert module.CAPS["phone_streams"] == 12 and module.CAPS["pc_streams"] == 16
    assert module.CAPS["phone_opens_per_minute"] == 60 and module.CAPS["accept_seconds"] == 10.0
    assert module.CAPS["h2_idle_seconds"] >= 180  # Draft 2: an idle phone connection stays 180 s.


# ---- reconnecting ------------------------------------------------------------------------------------
def test_reconnects_with_jittered_backoff_up_to_a_minute(tmp_path, monkeypatch):
    h = relay_wired(tmp_path, monkeypatch)
    relay = h.relay
    relay.settings.save("relay.example.com", PC, PC_TOKEN)
    relay.remote.data["relay_enabled"] = True
    relay.link_wanted = True
    relay.listener = SimpleNamespace(running=True, port=1)
    relay.keys.load()
    waits: list[tuple[float, float]] = []
    relay.jitter = lambda low, high: (waits.append((low, high)), high)[1]
    tries = {"n": 0}

    async def unreachable(path, limit):
        tries["n"] += 1
        raise OSError("unreachable")

    async def pause(seconds):
        if tries["n"] >= 9:
            relay.remote.data["relay_enabled"] = False  # Ends the loop (the gate closes).

    relay._dial = unreachable
    relay.pause = pause
    asyncio.run(relay._control())
    assert [high for _, high in waits] == [1, 2, 4, 8, 16, 32, 60, 60, 60]
    assert all(low == high / 2 for low, high in waits)  # Jittered within [b/2, b].
    assert relay.why == "unreachable"


def test_a_missing_pong_reconnects_and_a_pong_resets_the_backoff(tmp_path, monkeypatch):
    h = relay_wired(tmp_path, monkeypatch)
    relay = h.relay
    relay.settings.save("relay.example.com", PC, PC_TOKEN)
    relay.remote.data["relay_enabled"] = True
    relay.link_wanted = True
    relay.listener = SimpleNamespace(running=True, port=1)
    relay.keys.load()
    monkeypatch.setattr(relay_link, "PING_SECONDS", 0.05)
    monkeypatch.setattr(relay_link, "PONG_SECONDS", 0.3)
    relay.ready_known = False  # The control socket alone (1.1.77 dials data sockets ahead too).
    sessions: list[list[str]] = []

    class Silent:
        """A control socket that never answers (the first two), then one that answers once."""

        def __init__(self, answer: bool) -> None:
            self.answer, self.sent, self.transport = answer, [], None

        async def send(self, text):
            self.sent.append(text)

        async def recv(self):
            if self.answer:
                self.answer = False
                return json.dumps({"t": "pong"})
            await asyncio.sleep(10)

    made = iter([Silent(False), Silent(False), Silent(True), Silent(False)])

    async def dial(path, limit):
        found = next(made)
        sessions.append(found.sent)
        return found

    waits: list[float] = []
    relay.jitter = lambda low, high: (waits.append(high), 0.0)[1]
    relay.pause = lambda seconds: asyncio.sleep(0)
    relay._dial = dial

    async def run():
        task = asyncio.ensure_future(relay._control())
        for _ in range(200):
            await asyncio.sleep(0.02)
            if len(sessions) >= 4:
                break
        relay.remote.data["relay_enabled"] = False
        await asyncio.wait_for(task, 5)

    asyncio.run(run())
    assert len(sessions) == 4  # Each missing pong: a new control socket.
    assert all(sent and sent[0] == relay_link.PING for sent in sessions)
    assert len(sessions[0]) >= 2  # Pinged again every PING_SECONDS while waiting.
    assert waits[:3] == [1, 2, 1]  # The session that heard a pong started the backoff again.
