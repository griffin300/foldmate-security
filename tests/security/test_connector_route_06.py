"""Connectors follow the Private search (Tor) switch (CONNDIRECT, 2026-10-26): Direct by default, Tor
when the person turns the switch on, never a fallback between the two. The host sends its choice
in X-Connector-Route; the relay (app/domains/gateway.py) honours exactly "direct", and only when its
direct route is set up. Fakes only: nothing here leaves this PC."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

from app.config import Settings
from app.dashboard.routes import _require_same_origin_loopback_request
from app.domains import gateway
from app.domains.policy import ConnectorError
from bot_shell import domain_client, domain_service, lockdown, research_route
from bot_shell.domain_client import DIRECT, TOR
from bot_shell.domain_service import Domains
from bot_shell.domain_vault import Vault
from bot_shell.store import Store
from tests.security.test_domain_service import protected
from tests.security.test_domain_transport import TOKEN, URL

# Captured before any test patches httpx.AsyncClient: the test's own ASGI client uses it.
ASGI_CLIENT = httpx.AsyncClient
RELAY = "http://127.0.0.1:8088"
ORIGIN = {"Origin": RELAY}
CAPABILITY = "c" * 40
GRAPH_URL = "https://graph.microsoft.com/v1.0/me"
METADATA_URL = "https://auth.example.com/.well-known/openid-configuration"
DIRECT_PROXY = "socks5://direct-egress:1080"
SEARXNG_DIRECT = "http://searxng-direct:8080"
DISCOVER = {"operation": "discover", "endpoint": URL, "bearer": TOKEN}
CALL = DISCOVER | {"operation": "call", "name": "create_record", "arguments": {}, "expected_hash": "0" * 64, "version": "2025-06-18"}
GRAPH = {"operation": "graph", "method": "GET", "url": GRAPH_URL, "bearer": TOKEN}
OAUTH = {"operation": "get_json", "url": METADATA_URL}


def capability(routes):
    """The relay's capability answer. None is an older relay: Tor alone, and no "routes" at all."""
    if routes is None:
        return {"capability": CAPABILITY, "transport": "tor-only", "direct_fallback": False}
    transport = "tor-or-direct" if "direct" in routes else "tor-only"
    return {
        "capability": CAPABILITY,
        "transport": transport,
        "direct_fallback": False,
        "routes": list(routes),
    }


def fake_relay(monkeypatch, answer, *, fail=None):
    """The host's loopback client: the capability answer, then each call. Records every request as
    (path, X-Connector-Route). ``fail`` makes the call itself fail, as a dropped connection would."""
    seen = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, request.headers.get("x-connector-route")))
        if request.url.path == "/admin/connections/capability":
            return httpx.Response(200, json=answer)
        assert request.headers["x-connector-capability"] == CAPABILITY
        if fail == "connect":
            raise httpx.ConnectError("refused")
        if fail == "http":
            return httpx.Response(500, text="nothing useful")
        if request.url.path.endswith("/graph"):
            return httpx.Response(
                200,
                json={
                    "status": 200,
                    "json": {"value": []},
                    "location": None,
                    "content_base64": None,
                },
            )
        if request.url.path.endswith("/oauth"):
            return httpx.Response(200, json={"status": 200, "json": {"access_token": "x"}})
        return httpx.Response(200, json={"tools": []})

    monkeypatch.setattr(lockdown, "_active", False)
    monkeypatch.setattr(research_route, "port_owners", lambda port: {4242})  # It listens.
    monkeypatch.setattr(
        domain_client.loopback_http,
        "client",
        lambda **options: httpx.AsyncClient(transport=httpx.MockTransport(respond)),
    )
    return seen


def calls(seen):
    return [entry for entry in seen if entry[0] != "/admin/connections/capability"]


async def test_direct_is_sent_to_every_endpoint_when_the_relay_has_it(monkeypatch):
    seen = fake_relay(monkeypatch, capability(["tor", "direct"]))
    await domain_client.exchange(False, DISCOVER, route=DIRECT)
    await domain_client.graph(GRAPH, route=DIRECT)
    await domain_client.oauth(OAUTH, route=DIRECT)
    assert calls(seen) == [
        ("/admin/connections/mcp", "direct"),
        ("/admin/connections/graph", "direct"),
        ("/admin/connections/oauth", "direct"),
    ]


async def test_tor_is_sent_when_asked_and_when_no_route_is_given(monkeypatch):
    seen = fake_relay(monkeypatch, capability(["tor", "direct"]))
    await domain_client.exchange(False, DISCOVER, route=TOR)
    await domain_client.graph(GRAPH)  # No route given: Tor, the strict default.
    assert calls(seen) == [
        ("/admin/connections/mcp", "tor"),
        ("/admin/connections/graph", "tor"),
    ]


@pytest.mark.parametrize("answer", [capability(None), capability(["tor"])])
async def test_a_relay_without_the_direct_route_keeps_tor_and_never_the_reverse(
    monkeypatch, answer
):
    seen = fake_relay(monkeypatch, answer)
    await domain_client.exchange(False, DISCOVER, route=DIRECT)
    assert calls(seen) == [("/admin/connections/mcp", "tor")]


@pytest.mark.parametrize(
    "answer",
    [
        {
            "capability": CAPABILITY,
            "transport": "tor-or-direct",
            "direct_fallback": False,
            "routes": ["tor"],
        },
        {
            "capability": CAPABILITY,
            "transport": "tor-only",
            "direct_fallback": False,
            "routes": ["tor", "direct"],
        },
        {
            "capability": CAPABILITY,
            "transport": "tor-or-direct",
            "direct_fallback": True,
            "routes": ["tor", "direct"],
        },
        {
            "capability": CAPABILITY,
            "transport": "tor-or-direct",
            "direct_fallback": False,
            "routes": ["tor", "direct", "other"],
        },
        {
            "capability": CAPABILITY,
            "transport": "tor-or-direct",
            "direct_fallback": False,
            "routes": ["direct"],
        },
        {
            "capability": CAPABILITY,
            "transport": "direct",
            "direct_fallback": False,
            "routes": ["tor", "direct"],
        },
    ],
)
async def test_an_inconsistent_capability_answer_is_refused_before_any_call(monkeypatch, answer):
    seen = fake_relay(monkeypatch, answer)
    # The check runs inside the call's try, as it always has: it reads as Foldmate's own service not being ready.
    with pytest.raises(ConnectorError, match="private web service isn't ready"):
        await domain_client.exchange(False, DISCOVER, route=DIRECT)
    assert calls(seen) == []  # Nothing is sent to the relay's call endpoint.


async def test_a_failed_direct_call_is_not_retried_on_tor(monkeypatch):
    seen = fake_relay(monkeypatch, capability(["tor", "direct"]), fail="connect")
    with pytest.raises(ConnectorError) as failed:
        await domain_client.exchange(False, CALL, route=DIRECT)
    assert "no Tor fallback or automatic retry was used." in str(failed.value)
    with pytest.raises(ConnectorError, match="private web service isn't ready"):
        await domain_client.exchange(False, DISCOVER, route=DIRECT)  # Reading a tool list changes nothing: no warning.
    assert calls(seen) == [("/admin/connections/mcp", "direct")] * 2  # One attempt each, on Direct only.


@pytest.mark.parametrize("fail", ["connect", "http"])
async def test_a_failed_tor_call_is_not_retried_on_direct(monkeypatch, fail):
    seen = fake_relay(monkeypatch, capability(["tor", "direct"]), fail=fail)
    with pytest.raises(ConnectorError) as failed:
        await domain_client.graph(GRAPH, route=TOR)
    assert str(failed.value) == (
        "The Microsoft 365 request could not be completed through the private route. "
        "No direct fallback was used."
    )
    assert calls(seen) == [("/admin/connections/graph", "tor")]


async def test_the_direct_wording_for_graph_and_sign_in_is_its_own(monkeypatch):
    fake_relay(monkeypatch, capability(["tor", "direct"]), fail="connect")
    with pytest.raises(ConnectorError) as graph_failed:
        await domain_client.graph(GRAPH, route=DIRECT)
    assert str(graph_failed.value) == (
        "The Microsoft 365 request could not be completed directly, through this computer's direct route. "
        "No Tor fallback was used."
    )
    with pytest.raises(ConnectorError) as sign_in_failed:
        await domain_client.oauth(OAUTH, route=DIRECT)
    assert str(sign_in_failed.value) == (
        "The sign-in exchange could not be completed directly, through this computer's direct route. "
        "No Tor fallback was used."
    )


async def test_the_tor_sign_in_wording_is_the_one_shown_before(monkeypatch):
    fake_relay(monkeypatch, capability(["tor", "direct"]), fail="connect")
    with pytest.raises(ConnectorError) as failed:
        await domain_client.oauth(OAUTH, route=TOR)
    assert str(failed.value) == (
        "The sign-in exchange could not be completed through the private route. "
        "No direct fallback was used."
    )


@pytest.mark.parametrize("route", [DIRECT, TOR])
async def test_lockdown_refuses_connector_calls_on_both_routes_without_sending(monkeypatch, route):
    seen = fake_relay(monkeypatch, capability(["tor", "direct"]))
    monkeypatch.setattr(lockdown, "_active", True)
    with pytest.raises(lockdown.LockdownError):
        await domain_client.exchange(False, DISCOVER, route=route)
    with pytest.raises(lockdown.LockdownError):
        await domain_client.graph(GRAPH, route=route)
    with pytest.raises(lockdown.LockdownError):
        await domain_client.oauth(OAUTH, route=route)
    assert seen == []  # Not even the capability is asked.


async def test_the_switch_state_the_screen_shows(monkeypatch, tmp_path):
    store = Store(tmp_path / "route.sqlite")
    seen = fake_relay(monkeypatch, capability(["tor", "direct"]))
    assert await domain_client.route_state(store) == "direct"  # No saved choice: Direct.
    assert seen == [("/admin/connections/capability", None)]
    research_route.set_tor(store, True)
    assert await domain_client.route_state(store) == "tor"
    assert len(seen) == 1  # The switch on: the relay isn't asked at all.
    research_route.set_tor(store, False)
    fake_relay(monkeypatch, capability(["tor"]))
    assert await domain_client.route_state(store) == "tor_no_direct"
    fake_relay(monkeypatch, capability(None))
    assert await domain_client.route_state(store) == "tor_no_direct"

    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(
        domain_client.loopback_http,
        "client",
        lambda **options: httpx.AsyncClient(transport=httpx.MockTransport(unreachable)),
    )
    assert await domain_client.route_state(store) == "unknown"
    seen = fake_relay(monkeypatch, capability(["tor", "direct"]))
    monkeypatch.setattr(lockdown, "_active", True)
    assert await domain_client.route_state(store) == "unknown"
    assert seen == []  # Under lockdown the relay is never asked, even for its routes.


async def test_the_service_gives_each_call_the_switch_at_that_moment(monkeypatch, tmp_path):
    store = Store(tmp_path / "service.sqlite")
    asked = []

    async def relay(*args, route=TOR):
        asked.append(route)
        return {"status": 200, "json": {}}

    for name in ("exchange", "oauth_exchange", "graph_exchange"):
        monkeypatch.setattr(domain_service, name, relay)
    service = Domains(store, Vault(tmp_path, protected()))
    await service.transport(False, DISCOVER)  # The MCP relay.
    await service.graph(GRAPH)  # Microsoft 365.
    await service.oauth(OAUTH)  # Sign-in, and the token refresh (domain_oauth's relay).
    research_route.set_tor(store, True)
    await service.transport(False, DISCOVER)
    await service.graph(GRAPH)
    await service.oauth(OAUTH)
    research_route.set_tor(store, False)
    await service.oauth(OAUTH)
    assert asked == [DIRECT] * 3 + [TOR] * 3 + [DIRECT]


async def test_an_injected_relay_is_used_as_it_is(tmp_path):
    async def fake(local, payload):
        return {"fake": True}

    service = Domains(
        Store(tmp_path / "inject.sqlite"), Vault(tmp_path, protected()), transport=fake
    )
    assert service.transport is fake


def relay_app(settings):
    app = FastAPI()
    app.include_router(
        gateway.create_connector_router(settings, _require_same_origin_loopback_request)
    )
    return app


def direct_settings():
    return Settings(
        _env_file=None, searxng_direct_base_url=SEARXNG_DIRECT, direct_proxy_url=DIRECT_PROXY
    )


@pytest.fixture
def proxies(monkeypatch):
    """The relay's httpx.AsyncClient: each one it would open is recorded by its proxy, then refused
    (so the call stops before anything goes out, and the relay answers 409)."""
    seen = []

    def failing(**kwargs):
        seen.append(kwargs["proxy"])
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(httpx, "AsyncClient", failing)
    return seen


async def token_of(client):
    return (await client.get("/admin/connections/capability", headers=ORIGIN)).json()["capability"]


async def test_the_relay_says_which_routes_it_has():
    async with ASGI_CLIENT(
        transport=httpx.ASGITransport(app=relay_app(Settings(_env_file=None))), base_url=RELAY
    ) as client:
        plain = (await client.get("/admin/connections/capability", headers=ORIGIN)).json()
    async with ASGI_CLIENT(
        transport=httpx.ASGITransport(app=relay_app(direct_settings())), base_url=RELAY
    ) as client:
        direct = (await client.get("/admin/connections/capability", headers=ORIGIN)).json()
    assert plain == {
        "capability": plain["capability"],
        "transport": "tor-only",
        "direct_fallback": False,
        "routes": ["tor"],
    }
    assert direct == {
        "capability": direct["capability"],
        "transport": "tor-or-direct",
        "direct_fallback": False,
        "routes": ["tor", "direct"],
    }


@pytest.mark.parametrize(
    "path,body",
    [
        ("/admin/connections/mcp", DISCOVER),
        ("/admin/connections/graph", GRAPH),
        ("/admin/connections/oauth", OAUTH),
    ],
)
@pytest.mark.parametrize(
    "header,proxy_is_direct",
    [
        ("direct", True),
        ("tor", False),
        ("Direct", False),
        ("direct, tor", False),
        (None, False),
    ],
)
async def test_the_relay_takes_the_direct_route_only_for_exactly_direct(
    proxies, path, body, header, proxy_is_direct
):
    extra = {} if header is None else {"X-Connector-Route": header}
    async with ASGI_CLIENT(
        transport=httpx.ASGITransport(app=relay_app(direct_settings())), base_url=RELAY
    ) as client:
        headers = ORIGIN | {"X-Connector-Capability": await token_of(client)} | extra
        reply = await client.post(path, headers=headers, json=body)
    assert reply.status_code == 409  # Refused by the client it would open: nothing went out.
    assert len(proxies) == 1
    if proxy_is_direct:
        assert proxies[0] == DIRECT_PROXY
    else:
        assert proxies[0].startswith("socks5://connector-") and proxies[0].endswith(
            "@tor-fetch:9050"
        )


async def test_two_route_headers_are_not_exactly_one_so_they_are_tor(proxies):
    async with ASGI_CLIENT(
        transport=httpx.ASGITransport(app=relay_app(direct_settings())), base_url=RELAY
    ) as client:
        headers = [*(ORIGIN | {"X-Connector-Capability": await token_of(client)}).items()]
        reply = await client.post(
            "/admin/connections/graph",
            headers=[*headers, ("X-Connector-Route", "direct"), ("X-Connector-Route", "direct")],
            json=GRAPH,
        )
    assert reply.status_code == 409
    assert proxies[0].startswith("socks5://connector-")


async def test_a_direct_request_without_the_direct_route_is_refused_and_nothing_is_sent(proxies):
    async with ASGI_CLIENT(
        transport=httpx.ASGITransport(app=relay_app(Settings(_env_file=None))), base_url=RELAY
    ) as client:
        headers = ORIGIN | {"X-Connector-Capability": await token_of(client)}
        refused = await client.post(
            "/admin/connections/mcp",
            headers=headers | {"X-Connector-Route": "direct"},
            json=DISCOVER,
        )
        assert refused.status_code == 503 and "nothing was sent" in refused.text
        assert proxies == []
        # Control: the same relay still takes a Tor call (no header) and opens its client.
        tor = await client.post("/admin/connections/mcp", headers=headers, json=DISCOVER)
    assert tor.status_code == 409
    assert len(proxies) == 1 and proxies[0].startswith("socks5://connector-")


async def test_the_screen_doesnt_wait_on_a_relay_nothing_listens_for(monkeypatch, tmp_path):
    """W610: no listener on the relay's port reads as unknown at once; nothing is asked."""
    store = Store(tmp_path / "route.sqlite")
    seen = fake_relay(monkeypatch, capability(["tor", "direct"]))
    monkeypatch.setattr(research_route, "port_owners", lambda port: set())
    assert await domain_client.route_state(store) == "unknown" and seen == []
