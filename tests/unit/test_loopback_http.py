"""Foldmate's own HTTP clients share one TLS context (2026-10-02): httpx built and loaded
certifi's bundle for every client, about 0.25 s each on Windows, and each model step made
several. The shared context verifies exactly as httpx's default does."""

import asyncio
import re
import time

import certifi
import httpx
import pytest
import respx

from bot_shell import loopback_http
from mcp_bridge import llama_stdio


def test_the_tls_context_is_built_once_with_certifis_bundle():
    first, second = loopback_http.tls(), loopback_http.tls()
    assert first is second
    assert first.cert_store_stats()["x509_ca"] > 0  # certifi's authorities are loaded.
    assert first.verify_mode.name == "CERT_REQUIRED" and first.check_hostname
    assert certifi.where()


async def test_clients_share_it_and_stay_cheap():
    loopback_http.tls()  # Built once, as the first model step does.
    started = time.perf_counter()
    for _ in range(5):
        async with loopback_http.client(trust_env=False, timeout=5):
            pass
    assert (time.perf_counter() - started) / 5 < 0.05  # Was about 0.25 s each on Windows.


def test_the_browser_bridge_has_its_own_shared_context():
    """mcp_bridge ships without bot_shell (its container), so it builds the same context."""
    assert llama_stdio.tls() is llama_stdio.tls()
    assert llama_stdio.tls().cert_store_stats()["x509_ca"] > 0


async def test_the_environments_proxy_never_applies_by_default(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:9")
    async with loopback_http.client(timeout=5) as client:
        assert client.trust_env is False


# ---- A request the model server dropped before answering (2026-10-06) ----
async def serve(behaviours: list[str]):
    """A loopback server that reads each request whole, then does the next behaviour: "drop"
    closes with no answer, "half" sends the headers and part of the body, "ok" answers."""
    seen: list[bytes] = []
    queue = list(behaviours)

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        length = re.search(rb"content-length: *(\d+)", head, re.IGNORECASE)
        seen.append(await reader.readexactly(int(length.group(1))) if length else b"")
        what = queue.pop(0) if queue else "ok"
        if what == "ok":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        elif what == "half":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/v1/completions", seen


async def test_a_request_the_model_server_dropped_before_answering_is_sent_once_more():
    server, url, seen = await serve(["drop"])
    async with server, loopback_http.model_client(timeout=5) as client:
        response = await client.post(url, json={"prompt": "Say OK."})
    assert response.status_code == 200 and response.text == "ok"
    assert seen == [b'{"prompt":"Say OK."}'] * 2  # The same request, sent twice.


async def test_it_is_sent_once_more_only():
    server, url, seen = await serve(["drop", "drop"])
    async with server, loopback_http.model_client(timeout=5) as client:
        with pytest.raises(httpx.RemoteProtocolError):
            await client.post(url, json={"prompt": "Say OK."})
    assert len(seen) == 2


async def test_a_drop_after_the_answer_began_is_never_resent():
    """A streamed reply may already be on screen: sending it again would repeat it."""
    server, url, seen = await serve(["half"])
    async with server, loopback_http.model_client(timeout=5) as client:
        with pytest.raises(httpx.RemoteProtocolError):
            async with client.stream("POST", url, json={"prompt": "Say OK."}) as response:
                assert response.status_code == 200  # The answer began.
                await response.aread()
    assert len(seen) == 1


async def test_tool_and_web_requests_are_never_resent():
    """Foldmate's other clients reach tools and the web service: sent twice, a request could
    repeat what it does there."""
    server, url, seen = await serve(["drop"])
    async with server, loopback_http.client(timeout=5) as client:
        with pytest.raises(httpx.RemoteProtocolError):
            await client.post(url, json={"tool": "create_issue"})
    assert len(seen) == 1


DROPPED = httpx.RemoteProtocolError("Server disconnected without sending a response.")


async def test_the_context_check_and_short_replies_send_a_dropped_request_once_more(
    monkeypatch, tmp_path
):
    """Every request to the model server uses model_client: the context check before a reply
    (props, template, tokens) and housekeeping replies (a conversation's name); the reply itself
    is in tests/unit/test_model_failures.py."""
    from bot_shell import manager as manager_module
    from bot_shell.manager import LocalModel

    monkeypatch.setattr(manager_module, "WORK", tmp_path)
    (tmp_path / "api-key.txt").write_text("synthetic-key", encoding="utf-8")
    monkeypatch.setattr(manager_module, "port_listening", lambda port: True)
    props = {"default_generation_settings": {"n_ctx": 32768}, "model_path": "fixture.gguf"}
    title = {"choices": [{"message": {"role": "assistant", "content": "Oslo weather"}}]}
    with respx.mock:
        info = respx.get("http://127.0.0.1:8099/props").mock(
            side_effect=[DROPPED, httpx.Response(200, json=props)]
        )
        template = respx.post("http://127.0.0.1:8099/apply-template").mock(
            side_effect=[DROPPED, httpx.Response(200, json={"prompt": "fixture prompt"})]
        )
        tokens = respx.post("http://127.0.0.1:8099/tokenize").mock(
            side_effect=[DROPPED, httpx.Response(200, json={"tokens": [1] * 50})]
        )
        named = respx.post("http://127.0.0.1:8099/v1/chat/completions").mock(
            side_effect=[DROPPED, httpx.Response(200, json=title)]
        )
        model = LocalModel()
        measured = await model.measure([{"role": "user", "content": "Weather in Oslo?"}], [])
        assert measured["tokens"] == 50 and measured["capacity"] == 32768
        assert await model.short_reply([{"role": "user", "content": "Name it."}]) == "Oslo weather"
    assert [info.call_count, template.call_count, tokens.call_count, named.call_count] == [2] * 4


def test_the_coding_gateway_and_the_developer_api_use_it_by_default():
    from bot_shell.developer_api import DeveloperApi
    from bot_shell.model_gateway import ModelGateway
    from bot_shell.router import InferenceQueue

    for factory in (
        ModelGateway(InferenceQueue()).client_factory,
        DeveloperApi(None, InferenceQueue()).client_factory,
    ):
        made = factory()
        assert isinstance(made._transport, loopback_http.ResendDropped)
        asyncio.run(made.aclose())


async def test_the_measured_drop_a_kept_alive_connection_closed_before_request_two():
    """As measured (Inspector's P1): request 1 is answered on a kept-alive connection, request 2
    on that same connection is dropped, and it goes once more on a new connection."""
    seen: list[int] = []  # The connection each request arrived on.
    connections = 0

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        mine = connections
        while True:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, ConnectionError):
                break
            length = re.search(rb"content-length: *(\d+)", head, re.IGNORECASE)
            await reader.readexactly(int(length.group(1)) if length else 0)
            seen.append(mine)
            if mine == 1 and len(seen) == 2:
                break  # The server had closed this kept-alive connection: no answer.
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")  # Kept alive.
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/tokenize"
    async with server, loopback_http.model_client(timeout=5) as client:
        assert (await client.post(url, json={"content": "one"})).text == "ok"
        assert (await client.post(url, json={"content": "two"})).text == "ok"
    assert seen == [1, 1, 2]  # Request 2 dropped on connection 1, answered on connection 2.


async def test_a_timeout_is_never_resent():
    """A model that is slow, not gone: resending would double a long wait (Inspector's P4)."""
    seen: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        length = re.search(rb"content-length: *(\d+)", head, re.IGNORECASE)
        seen.append(await reader.readexactly(int(length.group(1)) if length else 0))
        await asyncio.sleep(2)  # Longer than the client waits.
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/v1/completions"
    async with server, loopback_http.model_client(timeout=0.5) as client:
        with pytest.raises(httpx.ReadTimeout):
            await client.post(url, json={"prompt": "Say OK."})
        await asyncio.sleep(0.3)
    assert len(seen) == 1


async def test_a_refused_connection_is_never_resent(monkeypatch):
    """Nothing serves the model (unloaded or restarted): that's "stopped", said at once."""
    calls: list[str] = []

    async def refused(self, request):
        calls.append(str(request.url))
        raise httpx.ConnectError("refused", request=request)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", refused)
    async with loopback_http.model_client(timeout=5) as client:
        with pytest.raises(httpx.ConnectError):
            await client.get("http://127.0.0.1:8099/props")
    assert len(calls) == 1


def test_the_model_client_shares_the_one_tls_context():
    """Not a new context per client: that cost 0.25 s each on Windows (2026-10-02)."""
    made = loopback_http.model_client()
    assert made._transport._pool._ssl_context is loopback_http.tls()
    asyncio.run(made.aclose())


async def test_a_body_that_cannot_be_read_twice_is_never_resent():
    async def body():
        yield b'{"prompt": "Say OK."}'

    server, url, seen = await serve(["drop"])
    async with server, loopback_http.model_client(timeout=5) as client:
        with pytest.raises(httpx.RemoteProtocolError):
            await client.post(url, content=body())
    assert len(seen) == 1
