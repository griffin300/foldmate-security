"""The cloud models' Tor route (app/cloud/relay.py; Inspector's review, 2026-10-02): the private web
service's relay takes the provider's https address, the key and the body from the host over
loopback with its own capability, and sends them over Tor with its own circuit credentials and
Tor-side name resolution (socks5h). It never logs anything, and every refusal is a fixed code.
A synthetic provider (httpx.MockTransport) stands in; nothing goes over the network."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import re
import time

import httpx
import pytest
from fastapi import FastAPI

from app.cloud import relay
from app.config import Settings
from app.dashboard.routes import _require_same_origin_loopback_request
from bot_shell import cloud_transport, lockdown

ORIGIN = "http://127.0.0.1:8088"
BASE = "https://api.example.com/v1"
KEY = "sk-canary-relay-0123456789"
PROMPT = "canary-prompt-relay-55aa"


def sse(*events: dict) -> bytes:
    return b"".join(f"data: {json.dumps(e)}\n\n".encode() for e in events) + b"data: [DONE]\n\n"


class Provider:
    """The synthetic provider behind Tor: records each request, answers as told."""

    def __init__(self, respond):
        self.respond, self.requests, self.proxies = respond, [], []

    def factory(self, proxy: str) -> httpx.AsyncClient:
        self.proxies.append(proxy)
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.respond(request)


def app_for(provider: Provider, settings: Settings | None = None) -> FastAPI:
    app = FastAPI()
    app.include_router(
        relay.create_cloud_router(
            settings or Settings(_env_file=None),
            _require_same_origin_loopback_request,
            client_factory=provider.factory,
        )
    )
    return app


async def capability(client: httpx.AsyncClient) -> dict[str, str]:
    token = (await client.get("/admin/cloud/capability", headers={"Origin": ORIGIN})).json()
    return {"Origin": ORIGIN, "X-Cloud-Capability": token["capability"]}


def good(request):
    return httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        content=sse({"choices": [{"delta": {"content": "Hi"}}]}),
    )


async def test_the_relay_needs_its_capability_and_a_public_https_address():
    provider = Provider(good)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_for(provider)), base_url=ORIGIN
    ) as client:
        assert (await client.get("/admin/cloud/capability")).status_code == 403  # Origin.
        headers = await capability(client)
        body = {"base_url": BASE, "key": KEY, "body": {"model": "m", "messages": []}}
        assert (
            await client.post("/admin/cloud/chat", json=body, headers={"Origin": ORIGIN})
        ).status_code == 403
        for bad in (
            "http://api.example.com/v1",
            "https://localhost/v1",
            "https://10.0.0.1/v1",
            "https://[::1]/v1",
            "https://user:pw@api.example.com/v1",
            "https://exampleabcdef.onion/v1",
        ):
            refused = await client.post(
                "/admin/cloud/chat", json=body | {"base_url": bad}, headers=headers
            )
            assert refused.status_code == 400, bad
        assert provider.requests == []  # Nothing went out.


async def test_each_request_has_its_own_tor_circuit_and_names_resolve_through_tor():
    provider = Provider(good)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_for(provider)), base_url=ORIGIN
    ) as client:
        headers = await capability(client)
        body = {"base_url": BASE, "key": KEY, "body": {"model": "m", "messages": []}}
        for _ in range(2):
            answered = await client.post("/admin/cloud/chat", json=body, headers=headers)
            assert answered.status_code == 200 and b'"Hi"' in answered.content
    assert len(provider.proxies) == 2 and provider.proxies[0] != provider.proxies[1]
    for proxy in provider.proxies:
        assert proxy.startswith("socks5h://cloud-") and proxy.endswith(":isolated@tor-fetch:9050")
    sent = provider.requests[0]
    assert str(sent.url) == BASE + "/chat/completions"
    assert sent.headers["authorization"] == "Bearer " + KEY


def test_the_default_client_never_follows_redirects_or_reads_the_environment():
    client = relay.tor_client("socks5h://cloud-x:isolated@tor-fetch:9050")
    assert client.follow_redirects is False and client._trust_env is False


@pytest.mark.parametrize(
    ("answer", "status", "code"),
    [
        (httpx.Response(401, json={"error": KEY + PROMPT}), 401, None),
        (
            httpx.Response(
                403, headers={"content-type": "text/html"}, content=b"<html>blocked</html>"
            ),
            403,
            "tor_refused",
        ),
        (
            httpx.Response(
                400,
                json={
                    "error": {
                        "code": "context_length_exceeded",
                        "message": "maximum context length " + PROMPT,
                    }
                },
            ),
            400,
            "too_long",
        ),
        (httpx.Response(429, json={"error": "slow down " + KEY}), 429, None),
        (httpx.Response(302, headers={"location": "https://elsewhere.example/"}), 302, None),
    ],
)
async def test_refusals_are_fixed_codes_and_nothing_is_logged(caplog, capsys, answer, status, code):
    caplog.set_level(logging.DEBUG)
    provider = Provider(lambda request: answer)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_for(provider)), base_url=ORIGIN
    ) as client:
        headers = await capability(client)
        body = {
            "base_url": BASE,
            "key": KEY,
            "body": {"messages": [{"role": "user", "content": PROMPT}]},
        }
        result = await client.post("/admin/cloud/chat", json=body, headers=headers)
    assert result.status_code == status and result.json() == {"code": code}
    assert KEY not in result.text and PROMPT not in result.text
    printed = capsys.readouterr()
    for text in (caplog.text, printed.out, printed.err):
        assert KEY not in text and PROMPT not in text
    assert len(provider.requests) == 1  # Never retried, never redirected.


@pytest.mark.parametrize(
    ("error", "status", "code"),
    [
        (httpx.ConnectError("down " + KEY), 502, "unreachable"),
        (httpx.ReadTimeout("slow " + KEY), 504, "timeout"),
    ],
)
async def test_a_provider_that_cant_be_reached_is_a_fixed_code(caplog, error, status, code):
    caplog.set_level(logging.DEBUG)

    def respond(request):
        raise error

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_for(Provider(respond))), base_url=ORIGIN
    ) as client:
        headers = await capability(client)
        body = {"base_url": BASE, "key": KEY, "body": {"messages": []}}
        result = await client.post("/admin/cloud/chat", json=body, headers=headers)
    assert result.status_code == status and result.json() == {"code": code}
    assert KEY not in caplog.text


async def test_without_strict_private_mode_the_relay_refuses():
    settings = Settings(_env_file=None)
    settings.direct_egress_allowed = True
    provider = Provider(good)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_for(provider, settings)), base_url=ORIGIN
    ) as client:
        assert (
            await client.get("/admin/cloud/capability", headers={"Origin": ORIGIN})
        ).status_code == 503
    assert provider.requests == []


async def test_the_model_list_returns_ids_only():
    def respond(request):
        return httpx.Response(
            200,
            json={"data": [{"id": "model-a", "owned_by": KEY}, {"id": "model-b"}], "secret": KEY},
        )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_for(Provider(respond))), base_url=ORIGIN
    ) as client:
        headers = await capability(client)
        result = await client.post(
            "/admin/cloud/models", json={"base_url": BASE, "key": KEY}, headers=headers
        )
    assert (
        result.json() == {"data": [{"id": "model-a"}, {"id": "model-b"}]} and KEY not in result.text
    )


async def test_host_to_relay_to_provider_end_to_end(monkeypatch):
    """The host's Tor route (cloud_transport.Transport) through this relay to the provider."""
    provider = Provider(good)
    app = app_for(provider)

    @contextlib.asynccontextmanager
    async def relay_client():
        lockdown.refuse("cloud")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
            yield client

    monkeypatch.setattr(cloud_transport, "relay_client", relay_client)
    transport = cloud_transport.Transport()
    events = [
        event
        async for event in transport.chat(
            {"route": "tor", "base_url": BASE, "key": KEY}, {"model": "m", "messages": []}
        )
    ]
    assert events == [{"choices": [{"delta": {"content": "Hi"}}]}]
    assert len(provider.requests) == 1


async def test_a_failed_close_frees_its_slot_exactly_once():
    """Inspector's review: closing the provider's connection may fail; the request still ends
    with its fixed code and gives its slot back once (a bounded semaphore would raise on a
    second release, and a lost slot would stall the fifth request)."""

    class Closing:
        def __init__(self, inner):
            self.inner = inner

        async def __aenter__(self):
            return await self.inner.__aenter__()

        async def __aexit__(self, *exc):
            await self.inner.__aexit__(*exc)
            raise RuntimeError("close failed " + KEY)

    provider = Provider(lambda request: httpx.Response(401, json={"error": KEY}))
    app = FastAPI()
    app.include_router(
        relay.create_cloud_router(
            Settings(_env_file=None),
            _require_same_origin_loopback_request,
            client_factory=lambda proxy: Closing(provider.factory(proxy)),
        )
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client:
        headers = await capability(client)
        body = {"base_url": BASE, "key": KEY, "body": {"messages": []}}
        for _ in range(6):
            result = await asyncio.wait_for(
                client.post("/admin/cloud/chat", json=body, headers=headers), 10
            )
            assert result.status_code == 401 and result.json() == {"code": None}
    assert len(provider.requests) == 6


# ---- OpenCode Zen's tunnel through this relay (phase 2; DESIGN-ZEN-EGRESS.md, section 3.4) --------
# The relay alone picks opencode.ai:443 and reaches it over Tor. Fakes only: a fake connector
# stands in for Tor, and the SOCKS test runs its own fake SOCKS server on loopback.

KEY_ID = re.compile(r"[0-9a-f]{32}")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class Sink:
    """An in-memory writer: what the relay wrote upstream, and whether it was closed."""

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


class Upstream:
    """One stream to opencode.ai:443 behind Tor (a fake): the relay's writes, and bytes the test
    feeds in for the relay to read."""

    def __init__(self, username: str) -> None:
        self.username = username
        self.reader = asyncio.StreamReader()
        self.writer = Sink()


class Tor:
    """The fake connector: records each connection's SOCKS user name, or fails as told."""

    def __init__(self, fail: BaseException | None = None) -> None:
        self.fail = fail
        self.made: list[Upstream] = []

    async def __call__(self, username: str):
        if self.fail is not None:
            raise self.fail
        upstream = Upstream(username)
        self.made.append(upstream)
        return upstream.reader, upstream.writer


def tunnel_app(tor: Tor, *, settings: Settings | None = None, clock=None) -> FastAPI:
    app = FastAPI()
    app.include_router(
        relay.create_cloud_router(
            settings or Settings(_env_file=None),
            _require_same_origin_loopback_request,
            client_factory=Provider(good).factory,
            tunnel_connect=tor,
            clock=clock or time.monotonic,
        )
    )
    return app


async def tunnel_post(client, path, headers, payload=None):
    if payload is None:
        return await client.post(path, headers=headers)
    return await client.post(path, json=payload, headers=headers)


def client_for(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN)


async def test_relay_version_is_4_and_the_capability_says_so():
    assert relay.RELAY_VERSION == 4  # 1.1.77: Claude's own Messages address (test_fusion_effort_1177), the cloud voices' endpoint.
    async with client_for(tunnel_app(Tor())) as client:
        answer = (await client.get("/admin/cloud/capability", headers={"Origin": ORIGIN})).json()
    assert answer["relay"] == 4 and answer["direct_fallback"] is False


@pytest.mark.parametrize(
    ("path", "payload"),
    [
        ("/admin/cloud/tunnel/open", None),
        ("/admin/cloud/tunnel/send", {"id": "a" * 32, "data": ""}),
        ("/admin/cloud/tunnel/receive", {"id": "a" * 32}),
        ("/admin/cloud/tunnel/close", {"id": "a" * 32}),
    ],
)
async def test_tunnel_endpoints_need_strict_mode_and_the_capability(path, payload):
    tor = Tor()
    async with client_for(tunnel_app(tor)) as client:
        origin = {"Origin": ORIGIN}
        assert (await tunnel_post(client, path, origin, payload)).status_code == 403
        wrong = origin | {"X-Cloud-Capability": "x" * 43}
        assert (await tunnel_post(client, path, wrong, payload)).status_code == 403
    loose = Settings(_env_file=None)
    loose.direct_egress_allowed = True
    async with client_for(tunnel_app(tor, settings=loose)) as client:
        answered = await tunnel_post(
            client, path, {"Origin": ORIGIN, "X-Cloud-Capability": "x" * 43}, payload
        )
        assert answered.status_code == 503
    assert tor.made == []


async def test_open_refuses_any_field_because_the_relay_alone_picks_the_target():
    tor = Tor()
    async with client_for(tunnel_app(tor)) as client:
        headers = await capability(client)
        for body in ({"host": "example.com", "port": 443}, {"host": "opencode.ai", "port": 443}):
            refused = await client.post("/admin/cloud/tunnel/open", json=body, headers=headers)
            assert refused.status_code == 400 and refused.json() == {"code": "invalid"}
        refused = await client.post("/admin/cloud/tunnel/open", content=b"x", headers=headers)
        assert refused.status_code == 400
    assert tor.made == []


async def test_nothing_connects_until_the_first_bytes_and_they_carry_the_tunnels_own_name():
    tor = Tor()
    async with client_for(tunnel_app(tor)) as client:
        headers = await capability(client)
        opened = await client.post("/admin/cloud/tunnel/open", headers=headers)
        assert opened.status_code == 200 and KEY_ID.fullmatch(opened.json()["id"])
        assert tor.made == []  # The host sends the checked ClientHello first.
        sent = await client.post(
            "/admin/cloud/tunnel/send",
            json={"id": opened.json()["id"], "data": b64(b"hello")},
            headers=headers,
        )
        assert sent.status_code == 200 and sent.json() == {"accepted": True}
    assert len(tor.made) == 1
    assert tor.made[0].username.startswith("zen-") and KEY_ID.fullmatch(tor.made[0].username[4:])
    assert bytes(tor.made[0].writer.written) == b"hello"


async def test_each_tunnel_gets_its_own_credentials():
    tor = Tor()
    async with client_for(tunnel_app(tor)) as client:
        headers = await capability(client)
        for _ in range(2):
            identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()
            await client.post(
                "/admin/cloud/tunnel/send",
                json={"id": identifier["id"], "data": b64(b"x")},
                headers=headers,
            )
    assert len({upstream.username for upstream in tor.made}) == 2


async def test_a_fifth_open_is_busy_and_a_closed_slot_is_free_again():
    async with client_for(tunnel_app(Tor())) as client:
        headers = await capability(client)
        ids = []
        for _ in range(4):
            opened = await client.post("/admin/cloud/tunnel/open", headers=headers)
            assert opened.status_code == 200
            ids.append(opened.json()["id"])
        busy = await client.post("/admin/cloud/tunnel/open", headers=headers)
        assert busy.status_code == 503 and busy.json() == {"code": "busy"}
        await client.post("/admin/cloud/tunnel/close", json={"id": ids[0]}, headers=headers)
        again = await client.post("/admin/cloud/tunnel/open", headers=headers)
        assert again.status_code == 200


async def test_a_send_over_64_kib_is_refused_before_anything_connects():
    tor = Tor()
    async with client_for(tunnel_app(tor)) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        too_big = b64(b"x" * (64 * 1024 + 1))
        refused = await client.post(
            "/admin/cloud/tunnel/send", json={"id": identifier, "data": too_big}, headers=headers
        )
        assert refused.status_code == 413 and refused.json() == {"code": "limit"}
        assert tor.made == []
        largest = await client.post(
            "/admin/cloud/tunnel/send",
            json={"id": identifier, "data": b64(b"x" * (64 * 1024))},
            headers=headers,
        )
        assert largest.status_code == 200


async def test_bytes_pass_unchanged_both_ways():
    tor = Tor()
    record = b"\x16\x03\x01" + bytes(range(256)) * 4
    async with client_for(tunnel_app(tor)) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        await client.post(
            "/admin/cloud/tunnel/send",
            json={"id": identifier, "data": b64(record)},
            headers=headers,
        )
        tor.made[0].reader.feed_data(b"reply-bytes")
        received = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
    assert bytes(tor.made[0].writer.written) == record
    assert received.json() == {"data": b64(b"reply-bytes"), "eof": False}


async def test_a_receive_returns_at_most_one_piece_the_host_accepts():
    """The host takes at most 32 KiB per receive (zen_tunnel.PIECE); more waits for the next."""
    tor = Tor()
    async with client_for(tunnel_app(tor)) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        await client.post(
            "/admin/cloud/tunnel/send", json={"id": identifier, "data": b64(b"x")}, headers=headers
        )
        tor.made[0].reader.feed_data(b"r" * (100 * 1024))
        received = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
    assert len(base64.b64decode(received.json()["data"])) == 32 * 1024


async def test_when_zen_ends_its_stream_the_relay_says_eof_and_frees_the_tunnel():
    tor = Tor()
    async with client_for(tunnel_app(tor)) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        await client.post(
            "/admin/cloud/tunnel/send", json={"id": identifier, "data": b64(b"x")}, headers=headers
        )
        tor.made[0].reader.feed_eof()
        ended = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
        after = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
    assert ended.json() == {"data": "", "eof": True}
    assert after.status_code == 410 and tor.made[0].writer.closed is True


async def test_a_receive_with_no_data_ends_after_its_wait_with_eof_false(monkeypatch):
    monkeypatch.setattr(relay, "TUNNEL_RECEIVE_SECONDS", 0.05)
    async with client_for(tunnel_app(Tor())) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        await client.post(
            "/admin/cloud/tunnel/send", json={"id": identifier, "data": b64(b"x")}, headers=headers
        )
        quiet = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
    assert quiet.status_code == 200 and quiet.json() == {"data": "", "eof": False}


async def test_close_is_idempotent_and_a_closed_tunnel_is_gone():
    tor = Tor()
    async with client_for(tunnel_app(tor)) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        await client.post(
            "/admin/cloud/tunnel/send", json={"id": identifier, "data": b64(b"x")}, headers=headers
        )
        for _ in range(2):
            closed = await client.post(
                "/admin/cloud/tunnel/close", json={"id": identifier}, headers=headers
            )
            assert closed.status_code == 200 and closed.json() == {"closed": True}
        after_send = await client.post(
            "/admin/cloud/tunnel/send", json={"id": identifier, "data": b64(b"x")}, headers=headers
        )
        after_receive = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
    assert after_send.status_code == 410 and after_send.json() == {"code": "gone"}
    assert after_receive.status_code == 410 and after_receive.json() == {"code": "gone"}
    assert tor.made[0].writer.closed is True


async def test_an_unknown_id_is_gone_and_a_malformed_id_is_invalid():
    async with client_for(tunnel_app(Tor())) as client:
        headers = await capability(client)
        unknown = "f" * 32
        sent = await client.post(
            "/admin/cloud/tunnel/send", json={"id": unknown, "data": b64(b"x")}, headers=headers
        )
        received = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": unknown}, headers=headers
        )
        malformed = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": "../" + "f" * 29}, headers=headers
        )
    assert sent.status_code == 410 and sent.json() == {"code": "gone"}
    assert received.status_code == 410 and received.json() == {"code": "gone"}
    assert malformed.status_code == 400 and malformed.json() == {"code": "invalid"}


async def test_the_idle_reaper_closes_a_tunnel_after_120_seconds(monkeypatch):
    monkeypatch.setattr(relay, "TUNNEL_REAP_SECONDS", 0.01)
    monkeypatch.setattr(relay, "TUNNEL_RECEIVE_SECONDS", 0.01)
    now = [1000.0]
    tor = Tor()
    async with client_for(tunnel_app(tor, clock=lambda: now[0])) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        await client.post(
            "/admin/cloud/tunnel/send", json={"id": identifier, "data": b64(b"x")}, headers=headers
        )
        now[0] = 1119.0  # Still inside the 120 seconds since the last bytes.
        alive = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
        assert alive.status_code == 200 and alive.json() == {"data": "", "eof": False}
        now[0] = 1121.0
        await asyncio.sleep(0.05)  # The reaper runs on its own.
        assert tor.made[0].writer.closed is True
        gone = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
    assert gone.status_code == 410


async def test_the_lifetime_is_1800_seconds_even_while_the_tunnel_is_busy():
    now = [1000.0]
    async with client_for(tunnel_app(Tor(), clock=lambda: now[0])) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        payload = {"id": identifier, "data": b64(b"x")}
        await client.post("/admin/cloud/tunnel/send", json=payload, headers=headers)
        # Busy: bytes every 100 s, so only the lifetime can end the tunnel.
        for at in range(1100, 2701, 100):
            now[0] = float(at)
            busy = await client.post("/admin/cloud/tunnel/send", json=payload, headers=headers)
            assert busy.status_code == 200, at
        now[0] = 2801.0  # 1801 seconds after it opened.
        late = await client.post("/admin/cloud/tunnel/send", json=payload, headers=headers)
    assert late.status_code == 410


async def test_a_failed_upstream_is_a_fixed_code_and_nothing_is_logged(caplog, capsys):
    caplog.set_level(logging.DEBUG)
    async with client_for(tunnel_app(Tor(fail=OSError("tor-fetch refused " + KEY)))) as client:
        headers = await capability(client)
        identifier = (await client.post("/admin/cloud/tunnel/open", headers=headers)).json()["id"]
        failed = await client.post(
            "/admin/cloud/tunnel/send", json={"id": identifier, "data": b64(b"x")}, headers=headers
        )
        assert failed.status_code == 502 and failed.json() == {"code": "unreachable"}
        assert KEY not in failed.text
        gone = await client.post(
            "/admin/cloud/tunnel/receive", json={"id": identifier}, headers=headers
        )
    assert gone.status_code == 410
    printed = capsys.readouterr()
    for text in (caplog.text, printed.out, printed.err):
        assert KEY not in text and "tor-fetch" not in text


async def test_socks5_asks_tor_for_opencode_ai_443_with_the_tunnels_user_name():
    """A loopback fake SOCKS5 server stands in for Tor's: it checks the greeting, the user name
    and password, and the CONNECT target, which must be the name (not an address) of opencode.ai."""
    seen: dict[str, object] = {}

    async def handle(reader, writer):
        version, count = await reader.readexactly(2)
        assert version == 5 and b"\x02" in await reader.readexactly(count)
        writer.write(b"\x05\x02")
        await writer.drain()
        assert await reader.readexactly(1) == b"\x01"
        user = await reader.readexactly((await reader.readexactly(1))[0])
        password = await reader.readexactly((await reader.readexactly(1))[0])
        seen["auth"] = (user.decode(), password.decode())
        writer.write(b"\x01\x00")
        await writer.drain()
        head = await reader.readexactly(4)
        assert head[:3] == b"\x05\x01\x00" and head[3] == 3  # CONNECT, by domain name.
        name = await reader.readexactly((await reader.readexactly(1))[0])
        port = int.from_bytes(await reader.readexactly(2), "big")
        seen["target"] = (name.decode(), port)
        writer.write(b"\x05\x00\x00\x01" + bytes(6))
        await writer.drain()
        writer.write((await reader.readexactly(4)).upper())  # The stream after the reply.
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    address = ("127.0.0.1", server.sockets[0].getsockname()[1])
    try:
        reader, writer = await relay.socks5_connect(
            address, "zen-" + "a" * 32, "isolated", relay.ZEN_HOST, relay.ZEN_PORT
        )
        writer.write(b"ping")
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(4), 5) == b"PING"
        writer.close()
    finally:
        server.close()
        await server.wait_closed()
    assert seen == {"auth": ("zen-" + "a" * 32, "isolated"), "target": ("opencode.ai", 443)}


async def test_a_socks5_refusal_is_an_error_and_its_connection_is_closed():
    async def refuse(reader, writer):
        await reader.readexactly(3)  # The greeting: version, one method.
        writer.write(b"\x05\x02")
        await writer.drain()
        await reader.readexactly(1)  # The user name and password's version.
        await reader.readexactly((await reader.readexactly(1))[0])
        await reader.readexactly((await reader.readexactly(1))[0])
        writer.write(b"\x01\x01")  # Refused: wrong user name or password.
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(refuse, "127.0.0.1", 0)
    address = ("127.0.0.1", server.sockets[0].getsockname()[1])
    try:
        with pytest.raises(OSError):
            await relay.socks5_connect(address, "zen-x", "isolated", relay.ZEN_HOST, relay.ZEN_PORT)
    finally:
        server.close()
        await server.wait_closed()
