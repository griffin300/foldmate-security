"""How a linked cloud model's requests leave this PC (bot_shell/cloud_models.py; the design's
section B, with the lead's and Inspector's conditions, 2026-10-02).

- Tor (the default for every provider): only through the private web service's relay
  (app/cloud/relay.py, 127.0.0.1:8088), which reaches the provider over Tor with its own
  circuit credentials and resolves names through Tor. Without that service the request is
  refused with a plain message. Never switched to Direct automatically.
- Direct, when the person chose it for that provider: https only, TLS always verified, no
  redirects, no proxy or certificate settings from the environment, and every address the name
  resolves to must be public, checked when the connection is made (not only when the address was
  typed), so a name can't be pointed at this PC or the local network afterwards.
- Local-only lockdown refuses before anything is sent and again at every chunk.
- A provider's error text is never shown, logged or passed on: each failure becomes one of a
  few fixed messages (cloud_models.fail). Nothing about a request is logged.
"""

from __future__ import annotations

import ipaddress
import json
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio
import httpcore
import httpx

from bot_shell import engine_idle, lockdown

RELAY = "http://127.0.0.1:8088"
LINE_LIMIT = 1024 * 1024  # One SSE line.
BODY_LIMIT = 32 * 1024 * 1024  # One whole streamed reply.
ERROR_LIMIT = 8192  # Read only to recognise "context too long"; never shown.
TIMEOUT = httpx.Timeout(180, connect=15)


def public(address: str) -> bool:
    """A globally routable unicast address. An IPv6 address that carries an IPv4 one is judged
    by it too (Inspector's review). IPv4-mapped and NAT64 (64:ff9b::/96, what a DNS64 network
    answers for every name) are judged by the IPv4 they reach; 6to4 and Teredo must pass both
    (ipaddress already counts them as not global)."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return routable(ip.ipv4_mapped)
        if ip in NAT64:
            return routable(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if not all(routable(v4) for v4 in [ip.sixtofour, *(ip.teredo or ())] if v4 is not None):
            return False
    return routable(ip)


NAT64 = ipaddress.ip_network("64:ff9b::/96")


def routable(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


class PublicBackend(httpcore.AsyncNetworkBackend):
    """Connects only after every address the name resolves to was checked as public, and then
    to one of those checked addresses: DNS rebinding can't point it at this PC or the LAN. TLS
    still verifies the certificate against the name (httpcore passes the request's host)."""

    def __init__(self) -> None:
        self.inner = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 -- httpcore's backend interface
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            found = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            raise httpcore.ConnectError("The name couldn't be resolved") from None
        addresses = [str(entry[4][0]) for entry in found]
        if not addresses or not all(public(address) for address in addresses):
            raise httpcore.ConnectError("Only public addresses are allowed")
        return await self.inner.connect_tcp(
            addresses[0],
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109 -- httpcore's backend interface
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Not allowed")

    async def sleep(self, seconds: float) -> None:
        await self.inner.sleep(seconds)


class CloudStream(httpx.AsyncByteStream):
    """A response body that stops at its next chunk once lockdown comes on."""

    def __init__(self, inner: httpx.AsyncByteStream) -> None:
        self.inner = inner

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self.inner:
            lockdown.refuse("cloud")
            yield chunk

    async def aclose(self) -> None:
        await self.inner.aclose()


class PublicTransport(httpx.AsyncHTTPTransport):
    """https with verified TLS, public addresses only, and lockdown at each request and chunk."""

    def __init__(self) -> None:
        super().__init__(verify=True, trust_env=False, http2=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=True, trust_env=False),
            max_connections=4,
            http1=True,
            http2=False,
            network_backend=PublicBackend(),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        lockdown.refuse("cloud")
        if request.url.scheme != "https":
            raise httpx.ConnectError("https only", request=request)
        response = await super().handle_async_request(request)
        assert isinstance(response.stream, httpx.AsyncByteStream)
        return httpx.Response(
            response.status_code,
            headers=response.headers,
            stream=CloudStream(response.stream),
            extensions=response.extensions,
        )


@asynccontextmanager
async def direct_client() -> AsyncIterator[httpx.AsyncClient]:
    lockdown.refuse("cloud")  # Before anything is resolved or sent.
    async with httpx.AsyncClient(
        transport=PublicTransport(),
        trust_env=False,
        follow_redirects=False,
        timeout=TIMEOUT,
    ) as client:
        yield client


@asynccontextmanager
async def relay_client() -> AsyncIterator[httpx.AsyncClient]:
    """Loopback to the private web service's relay; the relay alone reaches the provider."""
    lockdown.refuse("cloud")
    async with engine_idle.lease(), httpx.AsyncClient(
        transport=httpx.AsyncHTTPTransport(trust_env=False),
        trust_env=False,
        follow_redirects=False,
        timeout=TIMEOUT,
    ) as client:
        yield client


ANTHROPIC = "https://api.anthropic.com/v1"


def models_headers(base_url: str, key: str) -> dict[str, str]:
    """Anthropic's own /v1/models takes an API key as x-api-key with its API version (only its
    chat compatibility endpoint takes Bearer); every other provider, Bearer."""
    if base_url.rstrip("/") == ANTHROPIC:
        return {"x-api-key": key, "anthropic-version": "2023-06-01"}
    return {"Authorization": "Bearer " + key}


# The relay version each built-in provider needs on the Tor route (app/cloud/relay.py
# RELAY_VERSION). The relay runs in the app image, so it changes only when that image is
# rebuilt: an older one would send Anthropic's model list the wrong header (a "key refused" for
# a good key) and report OpenAI's and Google's location refusals as a refused key too.
# "zen" (phase 2): OpenCode Zen's tunnel endpoints (bot_shell/zen_tunnel.py), which an older
# relay doesn't have; checked before any tunnel is opened.
RELAY_NEEDED = {"anthropic": 2, "openai": 2, "gemini": 2, "zen": 3}


class Failure(Exception):
    """A request that didn't succeed, by kind only: cloud_models turns it into its message."""

    def __init__(self, kind: str, status: int = 0) -> None:
        super().__init__(kind)
        self.kind, self.status = kind, status


def kind_of(status: int, body: bytes) -> str:
    """The fixed kind of a provider's refusal. The body is read only to recognise a context
    that's too long or a refused location (OpenAI's and Google's exact codes, never any 403: a
    bad key must never read as a location problem); it's never kept, shown or logged."""
    text = body[:ERROR_LIMIT].decode("utf-8", "replace").lower()
    if status in {400, 403} and (
        "unsupported_country_region_territory" in text or "location is not supported" in text
    ):
        return "location"  # OpenAI's and Google's refusal of the request's country.
    if status in {401, 403}:
        return "key"
    if status == 404:
        return "not_found"
    if status in {408, 504}:
        return "timeout"
    if status == 429:
        return "rate"
    if status in {400, 413, 422}:
        if "context" in text and ("length" in text or "too long" in text or "maximum" in text):
            return "too_long"
        return "refused"
    if status >= 500:
        return "provider"
    return "refused"


async def events(response: httpx.Response) -> AsyncIterator[dict[str, Any]]:
    """Server-sent events as JSON objects, bounded; "[DONE]" ends the stream. Decoded bytes:
    a provider may compress its stream."""
    buffer, total = b"", 0
    async for chunk in response.aiter_bytes():
        total += len(chunk)
        if total > BODY_LIMIT:
            raise Failure("invalid")
        buffer += chunk
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            if len(line) > LINE_LIMIT:
                raise Failure("invalid")
            line = line.strip()
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if data == b"[DONE]":
                return
            try:
                event = json.loads(data)
            except ValueError:
                raise Failure("invalid") from None
            if isinstance(event, dict):
                if event.get("error") and not event.get("choices"):
                    # The provider's own error in the stream (Codex 1.1.1 #016): a failure, by
                    # kind only, never its text; before, the reply so far came back as finished.
                    raise Failure("provider")
                yield event
        if len(buffer) > LINE_LIMIT:
            raise Failure("invalid")


class Transport:
    """A provider's chat stream and model list, by the route the person chose for it."""

    def __init__(self, relay: str = RELAY) -> None:
        self.relay = relay

    async def chat(
        self, provider: dict[str, Any], body: dict[str, Any]
    ) -> AsyncIterator[dict[str, Any]]:
        if provider["route"] == "direct":
            async for event in self.direct_chat(provider, body):
                yield event
        else:
            async for event in self.tor_chat(provider, body):
                yield event

    async def models(self, provider: dict[str, Any]) -> list[str]:
        if provider["route"] == "direct":
            return await self.direct_models(provider)
        return await self.tor_models(provider)

    # ---- Direct ----
    async def direct_chat(
        self, provider: dict[str, Any], body: dict[str, Any]
    ) -> AsyncIterator[dict[str, Any]]:
        try:
            async with (
                direct_client() as client,
                client.stream(
                    "POST",
                    provider["base_url"] + "/chat/completions",
                    json=body,
                    headers={
                        "Authorization": "Bearer " + provider["key"],
                        "Accept": "text/event-stream",
                    },
                ) as response,
            ):
                if response.status_code != 200:
                    raise Failure(
                        kind_of(response.status_code, await bounded(response)), response.status_code
                    )
                async for event in events(response):
                    yield event
        except (Failure, lockdown.LockdownError):
            raise
        except httpx.TimeoutException:
            raise Failure("timeout") from None
        except (httpx.HTTPError, OSError, ValueError):
            raise Failure("unreachable") from None

    async def direct_models(self, provider: dict[str, Any]) -> list[str]:
        try:
            async with direct_client() as client:
                response = await client.get(
                    provider["base_url"] + "/models",
                    headers=models_headers(provider["base_url"], provider["key"]),
                )
                if response.status_code != 200:
                    raise Failure(
                        kind_of(response.status_code, response.content), response.status_code
                    )
                return model_ids(response.content)
        except (Failure, lockdown.LockdownError):
            raise
        except httpx.TimeoutException:
            raise Failure("timeout") from None
        except (httpx.HTTPError, OSError, ValueError):
            raise Failure("unreachable") from None

    async def models_prices(self, provider: dict[str, Any]) -> dict[str, dict[str, Any]]:
        """1.1.59: OpenRouter's live prices, from its /models list on the Direct route (the relay passes names only).
        US dollars per million tokens, and the context window; bounded, and only what parses."""
        if provider["route"] != "direct":
            return {}
        try:
            async with direct_client() as client:
                response = await client.get(
                    provider["base_url"] + "/models",
                    headers=models_headers(provider["base_url"], provider["key"]),
                )
                if response.status_code != 200:
                    raise Failure(kind_of(response.status_code, response.content), response.status_code)
                return model_prices(response.content)
        except (Failure, lockdown.LockdownError):
            raise
        except httpx.TimeoutException:
            raise Failure("timeout") from None
        except (httpx.HTTPError, OSError, ValueError):
            raise Failure("unreachable") from None

    # ---- Tor, through the relay ----
    async def capability(
        self, client: httpx.AsyncClient, provider: dict[str, Any] | None = None
    ) -> str:
        try:
            response = await client.get(
                self.relay + "/admin/cloud/capability", headers={"Origin": self.relay}
            )
            data = response.json() if response.status_code == 200 else {}
        except (httpx.HTTPError, OSError, ValueError):
            raise Failure("tor_service") from None
        token = data.get("capability") if isinstance(data, dict) else None
        if (
            not isinstance(token, str)
            or not 32 <= len(token) <= 128
            or data.get("transport") != "tor-only"
            or data.get("direct_fallback") is not False
        ):
            raise Failure("tor_service")
        version = data.get("relay")
        needed = RELAY_NEEDED.get(str((provider or {}).get("kind")), 1)
        if (version if type(version) is int else 1) < needed:
            raise Failure("relay_outdated")  # Before anything is sent.
        return token

    def relayed(self, status: int, response_code: Any) -> Failure:
        """The relay's own refusals carry a fixed code; anything else is the provider's status."""
        if response_code in {
            "tor_refused",
            "unreachable",
            "timeout",
            "tor_service",
            "too_long",
            "location",
        }:
            return Failure(str(response_code), status)
        return Failure(kind_of(status, b""), status)

    async def tor_chat(
        self, provider: dict[str, Any], body: dict[str, Any]
    ) -> AsyncIterator[dict[str, Any]]:
        try:
            async with relay_client() as client:
                token = await self.capability(client, provider)
                async with client.stream(
                    "POST",
                    self.relay + "/admin/cloud/chat",
                    json={"base_url": provider["base_url"], "key": provider["key"], "body": body},
                    headers={"Origin": self.relay, "X-Cloud-Capability": token},
                ) as response:
                    if response.status_code != 200:
                        raw = await bounded(response)
                        try:
                            code = json.loads(raw).get("code")
                        except (ValueError, AttributeError):
                            code = None
                        # A context that's too long is recognised by the relay, which never
                        # passes the provider's text on.
                        if code == "too_long":
                            raise Failure("too_long", response.status_code)
                        raise self.relayed(response.status_code, code)
                    async for event in events(response):
                        lockdown.refuse("cloud")
                        yield event
        except (Failure, lockdown.LockdownError):
            raise
        except httpx.TimeoutException:
            raise Failure("timeout") from None
        except (httpx.HTTPError, OSError, ValueError):
            raise Failure("tor_service") from None

    async def tor_models(self, provider: dict[str, Any]) -> list[str]:
        try:
            async with relay_client() as client:
                token = await self.capability(client, provider)
                response = await client.post(
                    self.relay + "/admin/cloud/models",
                    json={"base_url": provider["base_url"], "key": provider["key"]},
                    headers={"Origin": self.relay, "X-Cloud-Capability": token},
                )
                if response.status_code != 200:
                    try:
                        code = response.json().get("code")
                    except (ValueError, AttributeError):
                        code = None
                    raise self.relayed(response.status_code, code)
                return model_ids(response.content)
        except (Failure, lockdown.LockdownError):
            raise
        except httpx.TimeoutException:
            raise Failure("timeout") from None
        except (httpx.HTTPError, OSError, ValueError):
            raise Failure("tor_service") from None


async def bounded(response: httpx.Response) -> bytes:
    raw = b""
    async for chunk in response.aiter_bytes():
        raw += chunk
        if len(raw) >= ERROR_LIMIT:
            break
    return raw[:ERROR_LIMIT]


def model_prices(content: bytes) -> dict[str, dict[str, Any]]:
    """1.1.59: each model's price in an OpenRouter-style /models answer: ``pricing.prompt`` and ``pricing.completion``
    (US dollars a token, as text) as dollars per million tokens, and ``context_length``. A model whose price doesn't
    parse, or is negative (OpenRouter's "-1" for a router), is left out: no price is ever guessed."""
    from bot_shell.cloud_models import MODEL_NAME

    if len(content) > 4 * 1024 * 1024:
        raise Failure("invalid")
    try:
        data = json.loads(content)
    except ValueError:
        raise Failure("invalid") from None
    items = data.get("data") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise Failure("invalid")
    found: dict[str, dict[str, Any]] = {}
    for item in items[:2000]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not MODEL_NAME.fullmatch(item["id"]):
            continue
        pricing = item.get("pricing") if isinstance(item.get("pricing"), dict) else {}
        try:
            prompt = float(str(pricing.get("prompt")))
            completion = float(str(pricing.get("completion")))
        except ValueError:
            continue
        if not (0 <= prompt < 1 and 0 <= completion < 1):
            continue
        context = item.get("context_length")
        found[item["id"]] = {
            "prompt_per_m": round(prompt * 1_000_000, 4),
            "completion_per_m": round(completion * 1_000_000, 4),
            "context": context if type(context) is int and 0 < context <= 100_000_000 else None,
        }
        if len(found) >= 500:
            break
    return found


def model_ids(content: bytes) -> list[str]:
    """The ids in an OpenAI-style /models answer, bounded and checked."""
    from bot_shell.cloud_models import MODEL_NAME

    if len(content) > 4 * 1024 * 1024:
        raise Failure("invalid")
    try:
        data = json.loads(content)
    except ValueError:
        raise Failure("invalid") from None
    items = data.get("data") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise Failure("invalid")
    ids = sorted(
        {
            item["id"]
            for item in items[:2000]
            if isinstance(item, dict)
            and isinstance(item.get("id"), str)
            and MODEL_NAME.fullmatch(item["id"])
        }
    )
    return ids[:500]
