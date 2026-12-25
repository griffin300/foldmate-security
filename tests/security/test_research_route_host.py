"""Private search (Tor), Foldmate's side (bot_shell/research_route.py, 2026-10-06): the person's
switch, kept in shell_meta; the route each tool call asks for; the header the private web
service reads (mcp_bridge.llama_stdio.private_session); and the switch's person-only routes.

The private web service is a fake that speaks just enough MCP; nothing leaves this computer."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager

import httpx
import httpx2
import mcp.client.streamable_http  # noqa: F401  # Before a test swaps httpx2.AsyncClient (306).
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from bot_shell import research_route
from bot_shell.manager import Manager
from bot_shell.router import InferenceQueue, Router, browser_tools
from bot_shell.secure_store import EncryptedStore
from bot_shell.web import ORIGIN, create_app
from mcp_bridge import llama_stdio
from tests.security.test_model_memory import unlocked


@pytest.fixture
def store(tmp_path):
    opened = EncryptedStore(tmp_path / "route.enc", AESGCM.generate_key(bit_length=256))
    yield opened
    opened.close()


def test_direct_is_the_default_and_only_the_web_tools_change(store):
    # The owner's order (2026-10-25): no saved choice is direct; no store at all keeps Tor.
    assert research_route.tor_on(store) is False and research_route.tor_on(None) is True
    # 2026-11-25 (the owner: "Follow the switch"): a research browser session takes the route too.
    for tool in ("search_web", "deep_research", "read_url", "read_urls", "browser_open"):
        assert research_route.route_for(store, tool) == "direct", tool
    research_route.set_tor(store, True)
    for tool in ("search_web", "deep_research", "read_url", "read_urls", "browser_open"):
        assert research_route.route_for(store, tool) == "tor", tool
    research_route.set_tor(store, False)
    assert research_route.tor_on(store) is False
    for tool in ("search_web", "deep_research", "read_url", "read_urls", "browser_open"):
        assert research_route.route_for(store, tool) == "direct", tool
    for tool in ("browser_navigate", "browser_observe"):  # 1.1.77: a session's steps need what its open needed.
        assert research_route.route_for(store, tool) == "direct", tool
    for tool in ("search_status", "anything"):
        assert research_route.route_for(store, tool) == "tor", tool
    research_route.set_tor(store, True)
    for tool in ("search_web", "browser_navigate", "browser_observe"):
        assert research_route.route_for(store, tool) == "tor", tool


@pytest.mark.parametrize("saved", ['{"tor": "no"}', '{"tor": 0}', "[]", "not json", '{"x": 1}'])
def test_anything_unreadable_or_unexpected_is_tor(store, saved):
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (research_route.KEY, saved))
    assert research_route.tor_on(store) is True


def fake_service(direct_route, seen):
    """/health, then a stateless MCP exchange: initialize, initialized and one tools/call."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/health":
            health = {
                "status": "healthy",
                "privacy_mode": "strict",
                "unsafe_fallback_enabled": False,
            }
            if direct_route is not None:
                health["direct_route"] = direct_route
            return httpx2.Response(200, json=health)
        if request.method != "POST":
            return httpx2.Response(405)
        message = json.loads(request.content)
        seen.append((message.get("method"), request.headers.get("x-research-route")))
        if message.get("method") == "initialize":
            result = {
                "protocolVersion": message["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake", "version": "1"},
            }
            return httpx2.Response(
                200, json={"jsonrpc": "2.0", "id": message["id"], "result": result}
            )
        if "id" not in message:
            return httpx2.Response(202)
        if message.get("method") == "tools/list":
            tools = [{"name": "search_web", "inputSchema": {"type": "object"}}]
            return httpx2.Response(
                200, json={"jsonrpc": "2.0", "id": message["id"], "result": {"tools": tools}}
            )
        result = {
            "content": [{"type": "text", "text": "{}"}],
            "structuredContent": {},
            "isError": False,
        }
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})

    return handler


@pytest.mark.parametrize(
    ("route", "direct_route", "header"),
    [
        ("tor", True, None),
        ("direct", True, "direct"),
        ("direct", False, None),  # The service has no direct route set up: Tor.
        ("direct", None, None),  # An older service, without the field: Tor.
    ],
)
async def test_the_header_goes_only_with_a_direct_session_to_a_service_that_has_one(
    monkeypatch, route, direct_route, header
):
    seen: list[tuple[str, str | None]] = []
    real = httpx2.AsyncClient
    monkeypatch.setattr(
        httpx2,
        "AsyncClient",
        lambda **kw: real(transport=httpx2.MockTransport(fake_service(direct_route, seen)), **kw),
    )
    async with llama_stdio.private_session(route) as session:
        await session.call_tool("search_web", {"query": "What is WAL?"})
    methods = [name for name, _ in seen]
    assert methods[:2] == ["initialize", "notifications/initialized"] and "tools/call" in methods
    assert {sent for _, sent in seen} == {header}  # Every request of the session, or none.


async def test_a_direct_session_still_needs_strict_mode(monkeypatch):
    def handler(request):
        return httpx2.Response(
            200,
            json={
                "status": "healthy",
                "privacy_mode": "development",
                "unsafe_fallback_enabled": True,
                "direct_route": True,
            },
        )

    real = httpx2.AsyncClient
    monkeypatch.setattr(
        httpx2,
        "AsyncClient",
        lambda **kw: real(transport=httpx2.MockTransport(handler), **kw),
    )
    with pytest.raises(RuntimeError, match="strict"):
        async with llama_stdio.private_session("direct"):
            pass


async def test_the_router_asks_for_the_persons_route_per_tool(store, monkeypatch):
    routes: list[tuple[str, str]] = []

    def private_session(route="tor", extra=None, *, tool=None):
        @asynccontextmanager
        async def opened():
            class Session:
                async def call_tool(self, name, args):
                    routes.append((name, route))
                    return type("Result", (), {"is_error": False, "structured_content": {}})()

            yield Session()

        return opened()

    monkeypatch.setattr(llama_stdio, "private_session", private_session)
    bot = store.create_bot("Aster", "", None, set())
    thread = store.create_thread(bot, "Route", "Synthetic")
    tools = {tool.name: tool for tool in browser_tools(store)}
    research_route.set_tor(store, True)  # The person's Tor on (the default is direct).
    await tools["search_web"].handler(thread, {"query": "What is WAL?"})
    research_route.set_tor(store, False)
    await tools["search_web"].handler(thread, {"query": "What is WAL?"})
    await tools["read_url"].handler(thread, {"url": "https://example.org/"})
    await tools["browser_open"].handler(thread, {"url": "https://example.org/"})
    assert routes == [
        ("search_web", "tor"),
        ("search_web", "direct"),
        ("read_url", "direct"),
        ("browser_open", "direct"),  # 2026-11-25: the research browser follows the switch.
    ]


def test_the_switch_is_the_persons_own_setting(tmp_path, monkeypatch):
    store = EncryptedStore(tmp_path / "web.enc", AESGCM.generate_key(bit_length=256))
    manager = Manager(store, Router(store, [], InferenceQueue()))
    available = {"value": True}
    asked: list[bool] = []

    async def direct_available():
        asked.append(True)
        return available["value"]

    monkeypatch.setattr(research_route, "direct_available", direct_available)
    app = create_app(store, "key", manager=manager)
    path = "/api/research-route"
    with TestClient(app, base_url=ORIGIN) as client:
        assert client.get(path).status_code == 401
        assert client.post(path, json={"tor": False}, headers={"Origin": ORIGIN}).status_code == 401
        headers = unlocked(client)
        # No saved choice: direct (the owner's order, 2026-10-25), so the service is asked.
        assert client.get(path).json() == {"tor": False, "direct_available": True}
        assert asked == [True]
        research_route.set_tor(store, True)
        asked.clear()
        # While Tor is on, the web service isn't asked: the answer wouldn't be shown.
        assert client.get(path).json() == {"tor": True, "direct_available": None}
        assert asked == []
        no_token = client.post(path, json={"tor": False}, headers={"Origin": ORIGIN})
        assert no_token.status_code == 403 and research_route.tor_on(store) is True
        for wrong in ({"tor": "off"}, {"tor": 0}, {}, {"tor": False, "x": 1}):
            assert client.post(path, json=wrong, headers=headers).status_code >= 400, wrong
        assert research_route.tor_on(store) is True
        off = client.post(path, json={"tor": False}, headers=headers)
        assert off.json() == {"tor": False, "direct_available": True}
        available["value"] = None  # The service isn't answering.
        assert client.get(path).json() == {"tor": False, "direct_available": None}
        asked.clear()
        assert client.post(path, json={"tor": True}, headers=headers).json() == {
            "tor": True,
            "direct_available": None,
        }
        assert asked == []
    store.close()


def test_programs_research_follows_the_switch_in_the_host(tmp_path):
    from bot_shell.model_controls import ModelControls
    from tests.security.test_developer_api import free_port

    store = EncryptedStore(tmp_path / "programs.enc", AESGCM.generate_key(bit_length=256))
    manager = Manager(store, Router(store, [], InferenceQueue()))
    app = create_app(
        store, "key", manager=manager, models=ModelControls(store), developer_port=free_port()
    )
    research = app.state.developer.native.web  # /foldmate/v1/research (native_api.NativeResearch)
    assert research.route() == "direct"  # No saved choice: direct (2026-10-25).
    research_route.set_tor(store, True)
    assert research.route() == "tor"
    research_route.set_tor(store, False)
    assert research.route() == "direct"
    store.close()


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ({"status": "healthy", "direct_route": True}, True),
        ({"status": "healthy", "direct_route": False}, False),
        ({"status": "healthy"}, False),  # An older service.
        ({"status": "healthy", "direct_route": "yes"}, False),
        (["not", "a", "dict"], False),
        ("not json", None),
        (None, None),  # Not answering.
    ],
)
async def test_whether_the_service_has_the_direct_route(monkeypatch, answer, expected):
    asked: list[str] = []

    def handler(request):
        asked.append(str(request.url))
        if answer is None:
            raise httpx.ConnectError("refused")
        if answer == "not json":
            return httpx.Response(200, content=b"<html>")
        return httpx.Response(200, json=answer)

    real = httpx.AsyncClient
    monkeypatch.setattr(research_route, "port_owners", lambda port: {4242})  # It listens.
    monkeypatch.setattr(
        research_route.httpx,
        "AsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(handler), **kw),
    )
    assert await research_route.direct_available() is expected
    assert asked == ["http://127.0.0.1:8088/health"]  # Loopback only.


def test_the_phone_is_told_when_its_searches_go_without_tor(tmp_path):
    """A phone-started search follows the PC's switch, so the phone's session says when it's off
    and which bots search (phone.js shows "web research · Tor off" above the message box)."""
    from tests.security.test_phone_parity import paired

    h, client, phone = paired(tmp_path)
    try:
        session = phone.get("/api/session").json()
        # No saved choice: direct (2026-10-25), so the phone says Tor is off.
        assert session["tor_off"] is True and session["bots"][0]["web"] is False
        research_route.set_tor(h.store, True)
        assert phone.get("/api/session").json()["tor_off"] is False
        h.store.set_tools(h.bot, {"search_web", "read_url"})
        research_route.set_tor(h.store, False)
        session = phone.get("/api/session").json()
        assert session["tor_off"] is True and session["bots"][0]["web"] is True
        research_route.set_tor(h.store, True)
        assert phone.get("/api/session").json()["tor_off"] is False
    finally:
        client.__exit__(None, None, None)
        h.store.close()
