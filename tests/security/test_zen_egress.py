"""OpenCode Zen egress, phase 1 (Direct only): the container's loopback CONNECT proxy and the host
tunnel (DESIGN-ZEN-EGRESS.md, section 6.2, cases 1 to 14). No network: the worker's stream
handler and the host tunnel run on fakes (a fake resolver, a fake connect, a fake clock and
in-memory streams). The worker is loaded from its file with its runtime folder redirected."""

from __future__ import annotations

import asyncio
import base64
import importlib
import importlib.util
import json
import logging
from pathlib import Path
from types import SimpleNamespace

import anyio
import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bot_shell import lockdown, opencode_host, zen_models
from bot_shell.isolated_coder import WorkerChannel, container_command
from bot_shell.secure_store import EncryptedStore
from bot_shell.store import StateError

ROOT = Path(__file__).resolve().parents[2]
WORKER = ROOT / "config" / "coder" / "worker.py"
ZEN_MODEL = "hy4-flash-free"
PUBLIC = "93.184.216.34"  # example.com's address: globally routable, as checked by cloud_transport.
PRIVATE = "10.0.0.7"
OPENCODE_TARGET = {"host": "opencode.ai", "port": 443}


def zt():
    """bot_shell/zen_tunnel.py, imported when a test runs (so each test names its own failure)."""
    return importlib.import_module("bot_shell.zen_tunnel")


def load_worker(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("zen_worker_under_test", WORKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # The runtime folder is redirected the way tests/security/test_coder_update_250b.py does it.
    (tmp_path / "runtime").mkdir(exist_ok=True)
    monkeypatch.setattr(module, "Path", lambda path: tmp_path / str(path).lstrip("/"))
    return module


class Sink:
    """An in-memory stream writer: what was written, and whether it was closed."""

    def __init__(self) -> None:
        self.written = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.written.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    def is_closing(self) -> bool:
        return self.closed

    async def wait_closed(self) -> None:
        return None


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def length(number: int, size: int) -> bytes:
    return number.to_bytes(size, "big")


def client_hello(names=("opencode.ai",), ech: bool = False) -> bytes:
    """One cleartext TLS ClientHello record: SNI with the given host names (None: no SNI)."""
    extensions = b""
    if names is not None:
        entries = b"".join(b"\x00" + length(len(n), 2) + n.encode() for n in names)
        body = length(len(entries), 2) + entries
        extensions += b"\x00\x00" + length(len(body), 2) + body
    if ech:
        extensions += b"\xfe\x0d" + length(4, 2) + b"\x00\x00"
    hello = (
        b"\x03\x03"  # legacy_version
        + b"\x11" * 32  # random
        + b"\x00"  # empty session id
        + length(2, 2)
        + b"\x13\x01"  # one cipher suite
        + b"\x01\x00"  # null compression
        + length(len(extensions), 2)
        + extensions
    )
    handshake = b"\x01" + length(len(hello), 3) + hello
    return b"\x16\x03\x01" + length(len(handshake), 2) + handshake


class FakeGateway:
    port = 12345
    url = "http://127.0.0.1:12345/v1"
    key = "container-only"
    token = None


@pytest.fixture(autouse=True)
def lockdown_restored():
    saved_active, saved_listeners = lockdown._active, list(lockdown._listeners)
    yield
    lockdown._active = saved_active
    lockdown._listeners[:] = saved_listeners


@pytest.fixture
def network(monkeypatch):
    """A fake resolver (answers in order; the last repeats) and a fake connect."""
    seen = SimpleNamespace(resolve=[], connect=[], streams=[], answers=[[PUBLIC]], on_connect=None)

    async def getaddrinfo(host, port, **kwargs):
        seen.resolve.append((host, port))
        answer = seen.answers[0] if len(seen.answers) == 1 else seen.answers.pop(0)
        return [(2, 1, 6, "", (address, port)) for address in answer]

    async def open_connection(address, port, **kwargs):
        seen.connect.append((address, port))
        if seen.on_connect is not None:  # Something that happens while the socket is opening.
            seen.on_connect()
        reader = asyncio.StreamReader()
        writer = Sink()
        seen.streams.append((reader, writer))
        return reader, writer

    monkeypatch.setattr(anyio, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(asyncio, "open_connection", open_connection)
    return seen


def channel(*, clock=None, zen: bool = True, route: str = "direct"):
    tunnel = zt().Tunnel(route, clock=clock) if clock is not None else zt().Tunnel(route)
    return WorkerChannel(
        SimpleNamespace(data=b""), FakeGateway(), zen=tunnel if zen else None
    ), tunnel


async def open_tunnel(ch) -> str:
    opened = await ch("private/tunnel_open", dict(OPENCODE_TARGET))
    assert isinstance(opened["id"], str)
    return opened["id"]


async def send(ch, identifier: str, data: bytes) -> None:
    await ch("private/tunnel_send", {"id": identifier, "data": b64(data)})


# ---- 1. CONNECT allowlist, worker side ------------------------------------------------------------
@pytest.mark.parametrize(
    "head",
    [
        b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
        b"CONNECT opencode.ai:80 HTTP/1.1\r\n\r\n",
        b"CONNECT 93.184.216.34:443 HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\n\r\n",
        b"CONNECT opencode.ai:443 HTTP/1.1 extra\r\n\r\n",
        b"CONNECT opencode.ai:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        b"CONNECT opencode.ai:443 HTTP/1.1\r\nHost: opencode.ai:443\r\nHost: opencode.ai:443\r\n\r\n",
        b"CONNECT opencode.ai:443 HTTP/1.1\r\nX-Pad: " + b"a" * 2000 + b"\r\n\r\n",
    ],
)
async def test_worker_refuses_every_head_but_the_fixed_target_before_any_rpc(
    tmp_path, monkeypatch, head
):
    worker = load_worker(tmp_path, monkeypatch)
    rpcs = []

    async def rpc(method, params):
        rpcs.append(method)
        return {"id": "a" * 32}

    instance = worker.Worker()
    instance.rpc = rpc
    reader = asyncio.StreamReader(limit=64 * 1024)
    reader.feed_data(head)
    reader.feed_eof()
    writer = Sink()
    await instance.tunnel(reader, writer)
    assert bytes(writer.written).startswith(b"HTTP/1.1 403")
    assert rpcs == []


async def test_worker_forwards_the_bytes_it_is_given_unchanged(tmp_path, monkeypatch):
    worker = load_worker(tmp_path, monkeypatch)
    calls = []

    async def rpc(method, params):
        calls.append((method, params))
        if method == "private/tunnel_open":
            return {"id": "b" * 32}
        if method == "private/tunnel_receive":
            await asyncio.sleep(3600)  # Nothing comes back; the client's end closes the tunnel.
        return {"closed": True}

    instance = worker.Worker()
    instance.rpc = rpc
    reader = asyncio.StreamReader()
    reader.feed_data(
        b"CONNECT opencode.ai:443 HTTP/1.1\r\nHost: opencode.ai:443\r\n\r\nClientHello-bytes"
    )
    reader.feed_eof()
    writer = Sink()
    await asyncio.wait_for(instance.tunnel(reader, writer), 5)
    sent = [params for method, params in calls if method == "private/tunnel_send"]
    assert [base64.b64decode(p["data"]) for p in sent] == [b"ClientHello-bytes"]
    assert bytes(writer.written) == b"HTTP/1.1 200 Connection Established\r\n\r\n"
    assert calls[0] == ("private/tunnel_open", {"host": "opencode.ai", "port": 443})
    assert calls[-1] == ("private/tunnel_close", {"id": "b" * 32})


# ---- 2. Host open is fixed; nothing is resolved otherwise ------------------------------------------
async def test_host_open_accepts_only_opencode_port_443_and_resolves_nothing_else(network):
    ch, _ = channel()
    for params in (
        {"host": "example.com", "port": 443},
        {"host": "opencode.ai", "port": 80},
        {"host": PUBLIC, "port": 443},
        {"host": "opencode.ai"},
        {},
    ):
        with pytest.raises(StateError):
            await ch("private/tunnel_open", params)
    assert network.resolve == []


# ---- 3. SNI: the host reads the ClientHello, never decrypts it -------------------------------------
@pytest.mark.parametrize(
    "first",
    [
        client_hello(names=["example.com"]),
        client_hello(names=None),
        client_hello(names=["OPENCODE.AI"]),
        client_hello(names=["opencode.ai.example.com"]),
        client_hello(names=["opencode.ai"], ech=True),
        b"GET / HTTP/1.1\r\n\r\n",
        b"\x17\x03\x03\x00\x05hello",  # Application data, not a handshake.
        b"\x16\x03\x01" + length(16385, 2) + b"\x00" * 16385,  # Over 16 KB + 5.
    ],
    ids=[
        "example-com",
        "no-sni",
        "upper-case",
        "subdomain",
        "ech",
        "plain-http",
        "application-data",
        "oversize",
    ],
)
async def test_sni_must_be_exactly_opencode_ai_before_any_connect(network, first):
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    with pytest.raises(StateError):
        await send(ch, identifier, first)
    assert network.resolve == [] and network.connect == []


async def test_client_hello_split_over_three_sends_is_accepted_and_passed_on(network):
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    record = client_hello()
    await send(ch, identifier, record[:7])
    await send(ch, identifier, record[7:20])
    assert network.connect == []  # Still incomplete: nothing is connected yet.
    await send(ch, identifier, record[20:])
    assert network.connect == [(PUBLIC, 443)]
    assert bytes(network.streams[0][1].written) == record


async def test_a_refused_first_record_closes_the_tunnel(network):
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    with pytest.raises(StateError):
        await send(ch, identifier, client_hello(names=["example.com"]))
    with pytest.raises(StateError):
        await ch("private/tunnel_receive", {"id": identifier})


# ---- 4. Direct DNS: every address public, connect only to a checked one ----------------------------
async def test_a_name_with_one_private_address_among_public_ones_is_refused(network):
    network.answers = [[PUBLIC, PRIVATE]]
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    with pytest.raises(StateError):
        await send(ch, identifier, client_hello())
    assert network.resolve == [("opencode.ai", 443)] and network.connect == []


@pytest.mark.parametrize("answer", [["127.0.0.1"], ["10.0.0.7"], ["169.254.1.1"], []])
async def test_non_public_or_empty_answers_are_refused(network, answer):
    network.answers = [answer]
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    with pytest.raises(StateError):
        await send(ch, identifier, client_hello())
    assert network.connect == []


async def test_rebinding_connects_only_to_the_address_that_was_checked(network):
    network.answers = [[PUBLIC], [PRIVATE]]  # The second answer would point at this PC.
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    await send(ch, identifier, client_hello())
    assert network.connect == [(PUBLIC, 443)]
    assert network.resolve == [("opencode.ai", 443)]


# ---- 5. Lockdown: before open, before each send and receive, and on change --------------------------
async def test_lockdown_on_at_open_resolves_and_connects_nothing(network, monkeypatch):
    monkeypatch.setattr(lockdown, "_active", True)
    ch, _ = channel()
    with pytest.raises(lockdown.LockdownError):
        await ch("private/tunnel_open", dict(OPENCODE_TARGET))
    assert network.resolve == [] and network.connect == []


async def test_lockdown_mid_tunnel_closes_sockets_and_refuses_the_next_send_and_receive(
    network, tmp_path
):
    store = EncryptedStore(tmp_path / "zen.enc", AESGCM.generate_key(bit_length=256))
    try:
        ch, _ = channel()
        identifier = await open_tunnel(ch)
        await send(ch, identifier, client_hello())
        _reader, upstream = network.streams[0]
        await lockdown.change(store, True)
        assert upstream.closed
        with pytest.raises(lockdown.LockdownError):
            await send(ch, identifier, b"more")
        with pytest.raises(lockdown.LockdownError):
            await ch("private/tunnel_receive", {"id": identifier})
        # Closing a tunnel is always allowed, so lockdown never leaves one open.
        assert await ch("private/tunnel_close", {"id": identifier}) == {"closed": True}
        await lockdown.change(store, False)
    finally:
        store.close()


async def test_lockdown_that_comes_on_while_connecting_writes_nothing(network, monkeypatch):
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    network.on_connect = lambda: monkeypatch.setattr(lockdown, "_active", True)
    with pytest.raises(lockdown.LockdownError):
        await send(ch, identifier, client_hello())
    _reader, upstream = network.streams[0]
    assert upstream.closed and bytes(upstream.written) == b""
    with pytest.raises(StateError):
        await ch("private/tunnel_receive", {"id": identifier})


# ---- 6. Route: Tor or Direct, chosen per project, and no other route is ever used instead ----------
def test_the_route_is_tor_or_direct_and_nothing_else(network):
    zt().Tunnel("tor")
    zt().Tunnel("direct")
    for route in ("relay", "", "Tor"):
        with pytest.raises(StateError):
            zt().Tunnel(route)
    assert network.connect == [] and network.resolve == []


RELAY = "http://127.0.0.1:8088"  # The private web service's relay, on loopback: the only address.
RELAY_TOKEN = "t" * 43  # The relay's capability, as the relay makes it (URL-safe, 43 characters).
RELAY_ID = "a" * 32  # The relay's tunnel id, 128 bits.


def relay_routes(respx_mock, *, version: int = 3, open_status: int = 200):
    """The relay's tunnel routes on loopback (respx). Any other request fails the test: respx
    raises for an unmocked URL, and nothing here is a real network call."""
    answer = {"id": RELAY_ID} if open_status == 200 else {"code": "busy"}
    return SimpleNamespace(
        capability=respx_mock.get(RELAY + "/admin/cloud/capability").mock(
            return_value=httpx.Response(
                200,
                json={
                    "capability": RELAY_TOKEN,
                    "transport": "tor-only",
                    "direct_fallback": False,
                    "relay": version,
                },
            )
        ),
        open=respx_mock.post(RELAY + "/admin/cloud/tunnel/open").mock(
            return_value=httpx.Response(open_status, json=answer)
        ),
        send=respx_mock.post(RELAY + "/admin/cloud/tunnel/send").mock(
            return_value=httpx.Response(200, json={"accepted": True})
        ),
        receive=respx_mock.post(RELAY + "/admin/cloud/tunnel/receive").mock(
            return_value=httpx.Response(200, json={"data": "", "eof": False})
        ),
        close=respx_mock.post(RELAY + "/admin/cloud/tunnel/close").mock(
            return_value=httpx.Response(200, json={"closed": True})
        ),
    )


async def test_the_tor_route_talks_only_to_the_relay_and_never_connects_directly(
    network, respx_mock
):
    routes = relay_routes(respx_mock)
    ch, _ = channel(route="tor")
    identifier = await open_tunnel(ch)
    assert routes.open.call_count == 0  # Nothing reaches the relay before the checked ClientHello.
    record = client_hello()
    await send(ch, identifier, record)
    assert network.resolve == [] and network.connect == []
    assert routes.open.call_count == 1 and routes.send.call_count == 1
    assert routes.open.calls.last.request.content == b""  # No field: the relay picks the target.
    assert json.loads(routes.send.calls.last.request.content) == {
        "id": RELAY_ID,
        "data": b64(record),
    }
    assert routes.send.calls.last.request.headers["x-cloud-capability"] == RELAY_TOKEN
    for mocked in (routes.capability, routes.open, routes.send):
        url = mocked.calls.last.request.url
        assert (url.host, url.port) == ("127.0.0.1", 8088)


async def test_the_tor_route_sends_nothing_when_the_first_record_is_refused(network, respx_mock):
    routes = relay_routes(respx_mock)
    ch, _ = channel(route="tor")
    identifier = await open_tunnel(ch)
    with pytest.raises(StateError):
        await send(ch, identifier, client_hello(names=["example.com"]))
    assert routes.capability.call_count == 0 and routes.open.call_count == 0
    assert routes.send.call_count == 0 and network.connect == []


async def test_a_relay_that_is_down_is_a_tunnel_error_and_never_a_direct_connection(
    network, respx_mock
):
    respx_mock.get(RELAY + "/admin/cloud/capability").mock(
        side_effect=httpx.ConnectError("refused")
    )
    ch, _ = channel(route="tor")
    identifier = await open_tunnel(ch)
    with pytest.raises(StateError) as refused:
        await send(ch, identifier, client_hello())
    assert str(refused.value) == zt().TOR_SERVICE
    assert network.resolve == [] and network.connect == []


async def test_a_relay_older_than_zen_needs_is_refused_before_any_tunnel_opens(network, respx_mock):
    routes = relay_routes(respx_mock, version=2)
    ch, _ = channel(route="tor")
    identifier = await open_tunnel(ch)
    with pytest.raises(StateError) as refused:
        await send(ch, identifier, client_hello())
    assert str(refused.value) == zt().OUTDATED
    assert routes.open.call_count == 0 and routes.send.call_count == 0
    assert network.resolve == [] and network.connect == []


async def test_a_relay_with_no_free_connection_is_a_tunnel_error(network, respx_mock):
    routes = relay_routes(respx_mock, open_status=503)
    ch, _ = channel(route="tor")
    identifier = await open_tunnel(ch)
    with pytest.raises(StateError) as refused:
        await send(ch, identifier, client_hello())
    assert str(refused.value) == zt().BUSY
    assert routes.send.call_count == 0 and network.connect == []


async def test_the_tor_route_passes_the_relays_bytes_and_its_end_to_opencode(network, respx_mock):
    routes = relay_routes(respx_mock)
    routes.receive.mock(
        side_effect=[
            httpx.Response(200, json={"data": b64(b"reply"), "eof": False}),
            httpx.Response(200, json={"data": "", "eof": True}),
        ]
    )
    ch, _ = channel(route="tor")
    identifier = await open_tunnel(ch)
    await send(ch, identifier, client_hello())
    assert await ch("private/tunnel_receive", {"id": identifier}) == {
        "data": b64(b"reply"),
        "done": False,
    }
    assert await ch("private/tunnel_receive", {"id": identifier}) == {"data": "", "done": True}


async def test_the_tor_route_tells_the_relay_to_close_when_the_host_closes(network, respx_mock):
    routes = relay_routes(respx_mock)
    ch, _ = channel(route="tor")
    identifier = await open_tunnel(ch)
    await send(ch, identifier, client_hello())
    assert await ch("private/tunnel_close", {"id": identifier}) == {"closed": True}
    for _ in range(100):  # The relay's close is sent in the background, after this returns.
        if routes.close.call_count:
            break
        await asyncio.sleep(0.01)
    assert routes.close.call_count == 1
    assert json.loads(routes.close.calls.last.request.content) == {"id": RELAY_ID}


async def test_lockdown_on_the_tor_route_refuses_before_any_relay_call(
    network, respx_mock, monkeypatch
):
    routes = relay_routes(respx_mock)
    ch, _ = channel(route="tor")
    identifier = await open_tunnel(ch)
    monkeypatch.setattr(lockdown, "_active", True)
    with pytest.raises(lockdown.LockdownError):
        await send(ch, identifier, client_hello())
    assert routes.capability.call_count == 0 and routes.open.call_count == 0
    assert network.connect == []


def test_the_relay_version_zen_needs_is_3():
    from bot_shell import cloud_transport

    assert cloud_transport.RELAY_NEEDED["zen"] == 3


async def test_a_zen_projects_sessions_are_kept_apart_by_route(tmp_path):
    """Its session stamp names the model and the route, so a route change starts fresh sessions."""
    from bot_shell import workspaces, zen_models
    from bot_shell.coding_service import CodingService
    from bot_shell.router import InferenceQueue

    store = EncryptedStore(tmp_path / "route.enc", AESGCM.generate_key(bit_length=256))
    try:
        folder = tmp_path / "project"
        folder.mkdir()
        bot = store.create_bot("Builder", "", folder, {"opencode_prompt"})
        workspaces.mark_project_bot(store, bot)
        project = store.create_project(bot, folder)
        coding = CodingService(
            store,
            AESGCM.generate_key(bit_length=256),
            InferenceQueue(),
            launch=lambda *args, **kwargs: None,
        )
        assert zen_models.save(store, project, True, ZEN_MODEL, "tor") is True
        over_tor = coding.route_stamp(project)
        assert zen_models.save(store, project, True, ZEN_MODEL, "direct") is True
        directly = coding.route_stamp(project)
    finally:
        store.close()
    assert over_tor == zen_models.stamp(ZEN_MODEL, "tor")
    assert directly == zen_models.stamp(ZEN_MODEL, "direct")
    assert over_tor != directly


# ---- 7. Identity: the bytes pass unchanged, both ways; nothing is added ----------------------------
async def test_bytes_pass_unchanged_both_ways_and_no_header_is_added(network):
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    record = client_hello()
    request = b"POST /zen/v1/chat/completions HTTP/1.1\r\nHost: opencode.ai\r\n\r\n{}"
    await send(ch, identifier, record)
    await send(ch, identifier, request)
    reader, upstream = network.streams[0]
    assert bytes(upstream.written) == record + request
    assert b"Authorization" not in bytes(upstream.written)
    reply = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {}\n\n"
    reader.feed_data(reply)
    received = await ch("private/tunnel_receive", {"id": identifier})
    assert base64.b64decode(received["data"]) == reply and received["done"] is False


# ---- 8. Native mode: refused with Zen, at the profile and before any worker starts ------------------
def test_native_mode_is_refused_with_zen_in_the_profile():
    with pytest.raises(StateError):
        opencode_host.configuration(FakeGateway.url, zen=ZEN_MODEL, native=True)


async def test_native_project_with_zen_on_is_refused_before_anything_starts(tmp_path, monkeypatch):
    from bot_shell import native_coder, zen_models
    from bot_shell.coding_service import CodingService
    from bot_shell.router import InferenceQueue

    store = EncryptedStore(tmp_path / "native.enc", AESGCM.generate_key(bit_length=256))
    try:
        monkeypatch.setattr(native_coder, "enabled", lambda store, project: True)
        monkeypatch.setattr(zen_models, "active_model", lambda store, project: ZEN_MODEL)
        # worker_for reads Zen's whole setting (model and route): patched too, so the refusal is Zen's, also on a PC
        # where OpenCode is installed (the dev tree had it on 2026-11-17; the test then reached the launch).
        monkeypatch.setattr(
            zen_models, "setting", lambda store, project: {"model": ZEN_MODEL, "route": zen_models.DEFAULT_ROUTE}
        )
        launched = []
        coding = CodingService(
            store,
            AESGCM.generate_key(bit_length=256),
            InferenceQueue(),
            launch=lambda *args, **kwargs: launched.append(args),
        )
        with pytest.raises(StateError, match="OpenCode Zen needs OpenCode's container"):
            await coding.worker_for(
                {"id": "p" * 8, "root": str(tmp_path)},
                lambda params: None,
                lambda params: None,
            )
        assert coding.warm is None and launched == []
    finally:
        store.close()


# ---- 9. Capability: a worker without egress never gets a tunnel -------------------------------------
def test_a_setup_reply_without_egress_refuses_before_any_tunnel_opens():
    from bot_shell import acp

    with pytest.raises(acp.ImageOutdated):
        acp.check_ready({"profile": {}, "egress": "zen"}, {"ready": True})
    acp.check_ready({"profile": {}, "egress": "zen"}, {"ready": True, "egress": 1})
    acp.check_ready({"profile": {}}, {"ready": True})  # Not Zen: nothing to check.


# ---- 10. Limits ---------------------------------------------------------------------------------
async def test_fifth_open_is_refused_as_no_free_slot_and_four_are_allowed(network):
    ch, tunnel = channel()
    ids = [await open_tunnel(ch) for _ in range(4)]
    assert len(set(ids)) == 4
    assert await ch("private/tunnel_open", dict(OPENCODE_TARGET)) == {"id": None}
    assert tunnel.open() is None
    assert network.resolve == []


def test_the_callbacks_of_a_full_worker_fit_the_acp_reader_budget():
    # Per tunnel: one send and one receive in flight; plus one model read and one checkpoint.
    assert 2 * zt().MAX_TUNNELS + 2 <= 16


async def test_per_tunnel_upload_limit_closes_that_tunnel(network, monkeypatch):
    monkeypatch.setattr(zt(), "PER_TUNNEL", 200)
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    await send(ch, identifier, client_hello())
    with pytest.raises(StateError):
        await send(ch, identifier, b"x" * 200)
    with pytest.raises(StateError):
        await ch("private/tunnel_receive", {"id": identifier})


async def test_per_session_limit_counts_both_ways_across_tunnels(network, monkeypatch):
    monkeypatch.setattr(zt(), "PER_SESSION", 300)
    ch, _ = channel()
    first = await open_tunnel(ch)
    record = client_hello()  # Under 100 bytes, upstream.
    await send(ch, first, record)
    network.streams[0][0].feed_data(b"r" * 200)  # 200 bytes downstream, read by the worker.
    await ch("private/tunnel_receive", {"id": first})
    second = await open_tunnel(ch)
    with pytest.raises(StateError):
        await send(ch, second, record)  # Valid, but over the session's total.
    assert network.connect == [(PUBLIC, 443)]


async def test_idle_for_120_seconds_in_both_directions_closes_the_tunnel(network):
    now = [1000.0]
    ch, _ = channel(clock=lambda: now[0])
    identifier = await open_tunnel(ch)
    await send(ch, identifier, client_hello())
    now[0] += 121
    received = await ch("private/tunnel_receive", {"id": identifier})
    assert received == {"data": "", "done": True}
    with pytest.raises(StateError):
        await ch("private/tunnel_receive", {"id": identifier})


async def test_lifetime_is_1800_seconds_even_when_busy(network):
    now = [1000.0]
    ch, _ = channel(clock=lambda: now[0])
    identifier = await open_tunnel(ch)
    await send(ch, identifier, client_hello())
    now[0] += 1801
    with pytest.raises(StateError):
        await send(ch, identifier, b"late")


async def test_no_client_hello_within_30_seconds_closes_the_tunnel(network):
    now = [1000.0]
    ch, _ = channel(clock=lambda: now[0])
    identifier = await open_tunnel(ch)
    now[0] += 31
    with pytest.raises(StateError):
        await send(ch, identifier, client_hello())
    assert network.connect == []


# ---- 11. Logging: nothing is logged, and words carry no host or byte count ------------------------
async def test_refusals_log_nothing_and_name_neither_host_nor_bytes(network, caplog):
    ch, _ = channel()
    identifier = await open_tunnel(ch)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(StateError) as refused:
        await send(ch, identifier, client_hello(names=["example.com"]))
    with pytest.raises(StateError) as closed:
        await ch("private/tunnel_send", {"id": "c" * 32, "data": b64(b"x")})
    assert "example.com" not in str(refused.value) and "example.com" not in str(closed.value)
    assert not any(char.isdigit() for char in str(refused.value))
    assert [r for r in caplog.records if "example.com" in r.getMessage()] == []
    assert [r for r in caplog.records if r.name.startswith("bot_shell.zen")] == []


# ---- 12. Environment: the proxy variable only for Zen; plain HTTP still fails closed ---------------
def fake_worker_env(worker, monkeypatch):
    captured = {"env": None, "servers": []}

    class Process:
        stdin = None
        stdout = None
        returncode = None

    async def start_server(handler, host, port, **kwargs):
        captured["servers"].append((host, port))

        class Server:
            def close(self):
                return None

            async def wait_closed(self):
                return None

        return Server()

    async def create_subprocess_exec(*args, **kwargs):
        captured["env"] = kwargs["env"]
        return Process()

    sent = []

    async def send(self, message):
        sent.append(message)

    async def restore(self):
        return None

    monkeypatch.setattr(worker.asyncio, "start_server", start_server)
    monkeypatch.setattr(worker.asyncio, "create_subprocess_exec", create_subprocess_exec)
    monkeypatch.setattr(worker.Worker, "send", send)
    monkeypatch.setattr(worker.Worker, "restore", restore)
    monkeypatch.setattr(worker.Worker, "spawn", lambda self, work: work.close())
    return captured, sent


async def test_proxy_variable_is_set_only_for_zen_and_plain_http_still_fails_closed(
    tmp_path, monkeypatch
):
    worker = load_worker(tmp_path, monkeypatch)
    captured, sent = fake_worker_env(worker, monkeypatch)
    await worker.Worker().setup({"id": 1, "params": {"profile": {}, "egress": "zen"}})
    env = captured["env"]
    assert env["HTTPS_PROXY"] == env["https_proxy"] == "http://127.0.0.1:8124"
    assert env["HTTP_PROXY"] == env["ALL_PROXY"] == "http://127.0.0.1:9"
    assert env["NO_PROXY"] == "127.0.0.1,localhost,::1"
    assert ("127.0.0.1", 8124) in captured["servers"]
    assert sent[-1] == {"jsonrpc": "2.0", "id": 1, "result": {"ready": True, "egress": 1}}

    captured, sent = fake_worker_env(worker, monkeypatch)
    await worker.Worker().setup({"id": 2, "params": {"profile": {}}})
    env = captured["env"]
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:9"
    assert "https_proxy" not in env
    assert ("127.0.0.1", 8124) not in captured["servers"]
    assert sent[-1] == {"jsonrpc": "2.0", "id": 2, "result": {"ready": True}}


# ---- 13. The host channel: only the four tunnel calls, with its own ids -----------------------------
async def test_unknown_tunnel_calls_and_foreign_ids_are_refused(network):
    ch, _ = channel()
    with pytest.raises(StateError):
        await ch("private/tunnel_shell", {"command": "no"})
    identifier = await open_tunnel(ch)
    for forged in ("d" * 31, "../" + "d" * 29, "", 7):
        with pytest.raises(StateError):
            await ch("private/tunnel_close", {"id": forged})
    with pytest.raises(StateError):
        await ch("private/tunnel_send", {"id": "e" * 32, "data": b64(b"x")})
    plain, _ = channel(zen=False)
    with pytest.raises(StateError, match="unavailable"):
        await plain("private/tunnel_open", dict(OPENCODE_TARGET))
    assert await ch("private/tunnel_close", {"id": identifier}) == {"closed": True}


# ---- 14. The container is unchanged: no network, one mount, no new environment ----------------------
def test_container_command_keeps_no_network_one_mount_and_no_new_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "fixture-secret")
    command = container_command(tmp_path, "prm-coder-" + "a" * 32)
    assert command[command.index("--network") + 1] == "none"
    assert command.count("--mount") == 1
    assert "--env" not in command and "-e" not in command
    assert not any("8124" in word or "HTTPS_PROXY" in word for word in command)


# ---- Profile regression: a project without Zen is byte-identical to before ---------------------------
PINNED = {
    # 2026-10-23: re-pinned for one change only, OpenCode's question rule (deny -> allow: its
    # questions reach the person as a card, acp.py).
    # 2026-11-12: re-pinned for one change only, the agent prompt's web sentence (C2 gap 3: the coder has no
    # web access and says what it needs; with the old sentence put back, all three old digests come out again).
    # OC244 (1.1.70): re-pinned for one change only, compaction.background false (with it taken out, all three earlier
    # digests come out again).
    # 1.1.71: re-pinned for three changes only, KILLBYNAME's shell denies, COMPACTROOM's buffer on 64K+ windows and
    # KNOWHOW's coder rules (with all three taken out, the three 1.1.70 digests come out again).
    # NPREFIX (1.1.71): six -N/-Na/-Nam Stop-Process denies; without them, KNOWHOW's digests come out again.
    # MINED (1.1.71): the coder-rule sentences from tonight's session mining; without them, NPREFIX's digests come out.
    # KILLNET2 (1.1.72): fourteen more kill-by-name denies (.NET, spps, Get-Process | taskkill); without them, MINED's.
    # CODESTOP (1.1.77): the HIDES shell denies (character codes, encoded and decoded commands, node -e / python -c
    # launches); with HIDES empty, KILLNET2's digests come out again (8abf7e59, 942c0c7d, 175e85e6).
    # CODERRULES and CODETODO (1.1.77): the agent's text as `system`, rewritten, and experimental.todo; with the old
    # `prompt` back and no `experimental`, CODESTOP's come out again (3ac1a934, 7a4b8088, d67dae15).
    # OC267 (1.1.77): re-pinned for one change only, experimental.subagent_depth 1; without it, CODERRULES's come out again
    # (c452a398, d8fa6222, 81476ea9).
    # FEWSAFEGUARDS (b2bae9e35, 1.1.77; the owner, 2026-12-22): compared whole on 2026-12-24 with the profile before it. Gone: the
    # 116 denies (stopping programs by name, HIDES, secret files' names, .git), the git push and gh policies; and two of the agent's
    # sentences: secrets aren't mentioned, and it commits, pushes or publishes when the person asks. Nothing was added. A Zen
    # profile still asks before a secret file is read, and has no grep (test_code_secret_commands_1177.py).
    # One reply's room (cc023d9dc, 1.1.77): compared whole on 2026-12-24. Only compaction.buffer and compaction.keep are new, and
    # only for a small context; the two other digests are as they were.
    "plain": "d874ae308b3270fc2bc78c7ed76b2a3463b9f6b4ac6ebb6c44f5170f61fa9ebc",
    "context_agents": "e0a38c689a0045b79fd5fcb7ed657bbee65bc3e6ab130a7eec37d5b9566df66c",
    "analysis_office_route": "a9dd4752d76064119622e6ebe628a3a170f3f480bb6296a74ebbf18ca85d5a5a",
}


def test_profiles_without_zen_are_byte_identical_to_the_pinned_ones():
    import hashlib
    import json

    cases = {
        "plain": opencode_host.configuration("http://127.0.0.1:8123/v1"),
        "context_agents": opencode_host.configuration(
            "http://127.0.0.1:8123/v1", 40960, agents="/project/AGENTS.md"
        ),
        "analysis_office_route": opencode_host.configuration(
            "http://127.0.0.1:8123/v1", 65536, analysis=True, office=True, route="tok-x"
        ),
    }
    for name, profile in cases.items():
        digest = hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()
        assert digest == PINNED[name], name
        allowed = {"action": "provider.use", "resource": "private", "effect": "allow"}
        assert allowed in profile["policies"]
        assert "opencode" not in profile.get("providers", {})


def test_the_zen_profile_enables_opencode_and_this_pcs_model_only():
    """0.6: a Zen project's conversations may each pick this PC's model, so the profile also has
    the private provider: the container's own gateway address and its env-named key, no secret
    value and no other address. This PC's model is the default everywhere (the agent and
    small_model): only a chat on a Zen model switches its own session to it, so a local
    chat's compaction never reaches Zen. Every other provider stays denied."""
    profile = opencode_host.configuration("http://127.0.0.1:8123/v1", zen=ZEN_MODEL)
    allowed = {
        rule["resource"]
        for rule in profile["policies"]
        if rule["action"] == "provider.use" and rule["effect"] == "allow"
    }
    assert allowed == {"opencode", "private"}
    assert profile["model"] == profile["small_model"] == zen_models.LOCAL_MODEL
    assert profile["agents"]["local-coder"]["model"] == zen_models.LOCAL_MODEL
    assert set(profile["providers"]) == {"private"}
    settings = profile["providers"]["private"]["settings"]
    assert settings["baseURL"] == "http://127.0.0.1:8123/v1"
    assert settings["apiKey"] == "{env:PRM_CODER_GATEWAY_KEY}"
