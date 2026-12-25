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

import asyncio
import hashlib
import ipaddress
import itertools
import json
import re
import socket
import ssl
import time
from collections.abc import AsyncIterator, Iterable, Iterator
from contextlib import asynccontextmanager
from email.utils import parsedate_to_datetime
from typing import Any

import anyio
import httpcore
import httpx

from bot_shell import cloud_anthropic, cloud_credits, cloud_openai, engine_idle, lockdown, loopback_http
from mcp_bridge import web_address

RELAY = web_address.ENGINE  # This run's service, read when a call is made (web_address.at).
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


ATTEMPT_SECONDS = 4.0  # The wait for one address while others are left.
_six_first: bool | None = None  # Which kind goes first, once one answered where the other hadn't.


def in_turns(found: list[Any]) -> list[str]:
    """The addresses getaddrinfo gave, each once, IPv6 and IPv4 in turns from its first (or from
    the kind that answered last time, answered()): on a network where one of them goes nowhere, the
    second try is already the other."""
    addresses = list(dict.fromkeys(str(entry[4][0]) for entry in found))
    six, four = ([a for a in addresses if (":" in a) is kind] for kind in (True, False))
    six_first = (bool(addresses) and ":" in addresses[0]) if _six_first is None else _six_first
    pairs = (six, four) if six_first else (four, six)
    return [a for pair in itertools.zip_longest(*pairs) for a in pair if a is not None]


def answered(address: str, first: str) -> None:
    """``address`` answered. When it wasn't the first one tried, its kind goes first from now on:
    where IPv6 goes nowhere, only one request waits for it, not every step of every reply."""
    global _six_first
    if address != first:
        _six_first = ":" in address


def attempts(addresses: list[str], total: float | None) -> Iterator[tuple[str, float | None]]:
    """Each address with how long to wait for it: a short while when others are left, and never
    more than ``total`` seconds for all of them."""
    end = None if total is None else time.monotonic() + total
    for number, address in enumerate(addresses, 1):
        left = None if end is None else end - time.monotonic()
        if left is not None and left <= 0:
            return
        if number < len(addresses):
            left = ATTEMPT_SECONDS if left is None else min(ATTEMPT_SECONDS, left)
        yield address, left


class PublicBackend(httpcore.AsyncNetworkBackend):
    """Connects only after every address the name resolves to was checked as public, and then
    only to those checked addresses, in turn: DNS rebinding can't point it at this PC or the LAN.
    TLS still verifies the certificate against the name (httpcore passes the request's host)."""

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
        addresses = in_turns(found)
        if not addresses or not all(public(address) for address in addresses):
            raise httpcore.ConnectError("Only public addresses are allowed")
        failed: Exception = httpcore.ConnectTimeout("No address answered in time")
        for address, wait in attempts(addresses, timeout):
            lockdown.refuse("cloud")  # Before each one: the last may have taken a while.
            try:
                stream = await self.inner.connect_tcp(
                    address,
                    port,
                    timeout=wait,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except httpcore.ConnectTimeout:
                continue
            except httpcore.ConnectError as exc:
                failed = exc
                continue
            answered(address, addresses[0])
            return stream
        raise failed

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


def verified() -> ssl.SSLContext:
    """TLS that checks every certificate against the ones shipped with the app. Made once for every client the app has
    (loopback_http.tls): reading them took each request up to a second on a busy PC, twice over, and the whole app waited
    (a model list read in the background too)."""
    return loopback_http.tls()


class PublicTransport(httpx.AsyncHTTPTransport):
    """https with verified TLS, public addresses only, and lockdown at each request and chunk."""

    def __init__(self) -> None:
        super().__init__(verify=verified(), trust_env=False, http2=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=verified(),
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
    await asyncio.to_thread(verified)
    transport = PublicTransport()
    async with httpx.AsyncClient(
        transport=transport,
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
        transport=httpx.AsyncHTTPTransport(verify=loopback_http.tls(), trust_env=False),
        trust_env=False,
        follow_redirects=False,
        timeout=TIMEOUT,
    ) as client:
        yield client


ANTHROPIC = cloud_anthropic.ADDRESS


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
# "speech" (1.1.77): the cloud voices' endpoint (bot_shell/voice_cloud.py).
RELAY_NEEDED = {"anthropic": 2, "openai": 2, "gemini": 2, "zen": 3, "speech": 4}
NATIVE_RELAY = 4  # From this version on it takes Claude's own Messages address and OpenAI's Responses.


class Names(list):  # type: ignore[type-arg]
    """A provider's model names, as a plain list, with what its answer said about them and whether it was all of them
    (a page of a longer list proves nothing about a name that isn't on it)."""

    def __init__(self, names: Iterable[str] = (), facts: dict[str, dict[str, Any]] | None = None, whole: bool = True) -> None:
        super().__init__(names)
        self.facts, self.whole = facts or {}, whole


class Failure(Exception):
    """A request that didn't succeed, by kind only: cloud_models turns it into its message."""

    def __init__(self, kind: str, status: int = 0, wait: float = 0, went: bool = False) -> None:
        super().__init__(kind)
        self.kind, self.status, self.wait = kind, status, wait  # wait: the seconds it asked for (waits).
        self.went = went  # The provider had the request, and never said no to it (paid_for).


def went_out(exc: BaseException) -> bool:
    """Whether a request had left whole before it failed: its answer never came, or broke off."""
    return isinstance(exc, (httpx.ReadTimeout, httpx.ReadError, httpx.RemoteProtocolError))


def paid_for(exc: BaseException | None) -> bool:
    """Whether a request that ended before anything came back still counts: the person stopped it, or no answer came in time.
    The provider has read it by then, and may have thought about it for a minute. What it refused costs nothing."""
    return isinstance(exc, (asyncio.CancelledError, GeneratorExit)) or (isinstance(exc, Failure) and exc.went)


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
        if "prompt is too long" in text or (
            "context" in text and ("length" in text or "too long" in text or "maximum" in text)
        ):
            return "too_long"
        return "refused"
    if status >= 500:
        return "provider"
    return "refused"


def waits(response: httpx.Response) -> float:
    """The seconds a refusal asks to be left alone for (Retry-After: a number, or a date); 0 without any that reads."""
    said = response.headers.get("retry-after", "").strip()
    if re.fullmatch(r"[0-9]{1,9}", said):
        return float(said)
    try:
        return max(0.0, parsedate_to_datetime(said).timestamp() - time.time())
    except (TypeError, ValueError, OverflowError, OSError):
        return 0.0


async def received(response: httpx.Response) -> AsyncIterator[bytes]:
    """The body's bytes. A connection that drops after some came just ends them: what came is
    kept, and events() says whether the reply was finished."""
    began = False
    try:
        async for chunk in response.aiter_bytes():
            began = True
            yield chunk
    except httpx.HTTPError:
        if not began:
            raise


async def lines(response: httpx.Response) -> AsyncIterator[tuple[bytes, bool]]:
    """Each line of the body, bounded, with whether it had its line end: the last may have none."""
    buffer, total = b"", 0
    async for chunk in received(response):
        total += len(chunk)
        if total > BODY_LIMIT:
            raise Failure("invalid")
        buffer += chunk
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            if len(line) > LINE_LIMIT:
                raise Failure("invalid")
            yield line.strip(), True
        if len(buffer) > LINE_LIMIT:
            raise Failure("invalid")
    if buffer:
        yield buffer.strip(), False


async def objects(response: httpx.Response) -> AsyncIterator[dict[str, Any] | None]:
    """Server-sent events as JSON objects, bounded; None for "[DONE]", which ends the stream. Decoded
    bytes: a provider may compress its stream."""
    async for line, whole in lines(response):
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if data == b"[DONE]":
            yield None
            return
        try:
            event = json.loads(data)
        except ValueError:
            if not whole:
                return  # Half an event: the connection dropped inside it.
            raise Failure("invalid") from None
        if isinstance(event, dict):
            yield event


async def events(response: httpx.Response) -> AsyncIterator[dict[str, Any]]:
    """A chat stream's events. One that ends with neither "[DONE]" nor a finish reason was cut on
    its way ("cut"): the relay's looks like any other end (its passthrough)."""
    finished = False
    async for event in objects(response):
        if event is None:
            return
        if event.get("error") and not event.get("choices"):
            # The provider's own error in the stream (Codex 1.1.1 #016): a failure, by
            # kind only, never its text; before, the reply so far came back as finished.
            raise Failure("provider")
        choices = event.get("choices")
        finished = finished or any(
            isinstance(choice, dict) and choice.get("finish_reason")
            for choice in (choices if isinstance(choices, list) else [])
        )
        yield event
    if not finished:
        raise Failure("cut", went=True)


async def read_events(response: httpx.Response, reader: Any) -> AsyncIterator[dict[str, Any]]:
    """The same from Claude's own Messages stream (cloud_anthropic.Reader) or OpenAI's Responses (cloud_openai.Reader)."""
    async for event in objects(response):
        said = reader.read(event) if event is not None else None
        if reader.failed:
            raise Failure(getattr(reader, "why", "provider"))
        if said is not None:
            yield said
    if not reader.done:
        raise Failure("cut", went=True)


# OpenRouter passes a request on to the model's own provider: Claude's caches only where it is asked to, the others by
# themselves (openrouter.ai, Prompt caching, 2026-12-23).
ROUTER = "https://openrouter.ai/api/v1"


def with_cache(provider: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
    """The request, asking for the provider's cache where it has to be asked, and its effort where OpenRouter reads it
    ("reasoning": {"effort"}, its docs, 2026-12-23)."""
    if provider["base_url"].rstrip("/") == ROUTER and body.get("reasoning_effort"):
        body = {key: value for key, value in body.items() if key != "reasoning_effort"} | {"reasoning": {"effort": body["reasoning_effort"]}}
    if provider["base_url"].rstrip("/") == ROUTER and re.match(r"~?anthropic/", str(body.get("model"))):
        return body | {"cache_control": dict(cloud_anthropic.CACHE)}
    return body


class Transport:
    """A provider's chat stream and model list, by the route the person chose for it."""

    def __init__(self, relay: str = RELAY) -> None:
        self._relay = relay
        self.relay_version = 1  # As it last said (capability).
        self.steps = cloud_openai.Steps()  # OpenAI's encrypted thinking, for the steps after it: in memory only.

    @property
    def relay(self) -> str:
        """This run's relay, looked up at every call. A stored address was the engine's old port, where the voices over Tor
        sent a person's key while the relay itself had long been the native service (1.1.77, before its release)."""
        return web_address.at(self._relay)

    @relay.setter
    def relay(self, address: str) -> None:
        self._relay = address

    def asked(self, provider: dict[str, Any], body: dict[str, Any]) -> tuple[str, dict[str, Any], Any]:
        """Which of a provider's addresses a request goes to, in its shape, and what reads its stream (None: ``events``)."""
        if provider["base_url"].rstrip("/") == ANTHROPIC:
            return "messages", cloud_anthropic.request(body), cloud_anthropic.Reader()
        if cloud_openai.wanted(provider.get("kind"), body.get("model")):
            owner = hashlib.sha256(f"{provider['key']}|{body['model']}".encode()).hexdigest()
            return "responses", cloud_openai.request(body, self.steps, owner), cloud_openai.Reader(self.steps, owner)
        said = body["messages"]
        if len(said) > 1 and said[0].get("role") == said[1].get("role") == "system" and all(isinstance(m.get("content"), str) for m in said[:2]):
            # Not every provider takes two system messages; its cache goes by the words alone.
            body = body | {"messages": [said[0] | {"content": said[0]["content"] + "\n" + said[1]["content"]}, *said[2:]]}
        return "chat/completions", body, None

    async def chat(
        self, provider: dict[str, Any], body: dict[str, Any]
    ) -> AsyncIterator[dict[str, Any]]:
        if provider.get("kind") == cloud_credits.KIND:  # Paid with Foldmate credits: signed in, not keyed.
            async for event in cloud_credits.chat(self, provider, body):
                yield event
            return
        body = with_cache(provider, body)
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
        api, sent, reader = self.asked(provider, body)
        try:
            async with (
                provider.get("client", direct_client)() as client,
                client.stream(
                    "POST",
                    provider["base_url"].rstrip("/") + "/" + api,
                    json=sent,
                    headers=cloud_anthropic.headers(provider["key"])
                    if api == "messages"
                    else {
                        "Authorization": "Bearer " + provider["key"],
                        "Accept": "text/event-stream",
                    },
                ) as response,
            ):
                if response.status_code != 200:
                    raise Failure(
                        kind_of(response.status_code, await bounded(response)), response.status_code
                    )
                async for event in events(response) if reader is None else read_events(response, reader):
                    yield event
        except (Failure, lockdown.LockdownError):
            raise
        except httpx.TimeoutException as exc:
            raise Failure("timeout", went=went_out(exc)) from None
        except (httpx.HTTPError, OSError, ValueError) as exc:
            raise Failure("unreachable", went=went_out(exc)) from None

    async def direct_models(self, provider: dict[str, Any]) -> list[str]:
        try:
            whole = provider["base_url"].rstrip("/") == ANTHROPIC  # Its pages hold 20 names unless asked for more.
            async with direct_client() as client, client.stream(
                "GET",
                provider["base_url"] + "/models" + ("?limit=1000" if whole else ""),
                headers=models_headers(provider["base_url"], provider["key"]),
            ) as response:
                if response.status_code != 200:
                    raise Failure(
                        kind_of(response.status_code, await bounded(response)),
                        response.status_code,
                        waits(response),
                    )
                return await asyncio.to_thread(model_ids, await listed(response))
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
        self.relay_version = version if type(version) is int else 1
        if self.relay_version < needed:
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
                sent = {"base_url": provider["base_url"], "key": provider["key"], "body": body}
                # The same addresses as on the direct route. A relay before version 4 has the first one only: Claude still
                # answers there, without the cache or an effort; OpenAI's newer models don't, with tools. Over Tor either way.
                api, translated, reader = self.asked(provider, body)
                if self.relay_version >= NATIVE_RELAY and reader is not None:
                    sent |= {"api": api, "body": translated}
                elif api == "responses":
                    raise Failure("relay_outdated")  # Before anything is sent.
                else:
                    reader = None
                async with client.stream(
                    "POST",
                    self.relay + "/admin/cloud/chat",
                    json=sent,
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
                    async for event in events(response) if reader is None else read_events(response, reader):
                        lockdown.refuse("cloud")
                        yield event
        except (Failure, lockdown.LockdownError):
            raise
        except httpx.TimeoutException as exc:
            raise Failure("timeout", went=went_out(exc)) from None
        except (httpx.HTTPError, OSError, ValueError) as exc:
            raise Failure("tor_service", went=went_out(exc)) from None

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
                names = model_ids(response.content)  # The relay passes names only.
                if provider["base_url"].rstrip("/") == ANTHROPIC and len(names) >= 20:
                    names.whole = False  # Its first page: the relay asks for no more.
                return names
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


async def listed(response: httpx.Response) -> bytes:
    """A model list's bytes, at most cloud_lists.PUBLIC_LIMIT of them: given up as soon as there are more."""
    from bot_shell.cloud_lists import PUBLIC_LIMIT

    raw = bytearray()
    async for chunk in response.aiter_bytes():
        raw += chunk
        if len(raw) > PUBLIC_LIMIT:
            raise Failure("invalid")
    return bytes(raw)


async def read_public() -> bytes:
    """The public model list (cloud_lists.PUBLIC): one GET without a key, a name or a cookie, the same for everybody;
    public addresses, TLS and lockdown as every direct cloud request."""
    from bot_shell.cloud_lists import PUBLIC

    async with direct_client() as client, client.stream(
        "GET", PUBLIC, headers={"Accept": "application/json", "User-Agent": "Foldmate"}
    ) as response:
        if response.status_code != 200:
            raise Failure(kind_of(response.status_code, b""), response.status_code)
        return await listed(response)


def model_ids(content: bytes) -> Names:
    """The ids in an OpenAI-style /models answer, bounded and checked, with what it says about each (cloud_lists)."""
    from bot_shell import cloud_lists
    from bot_shell.cloud_models import MODEL_NAME

    if len(content) > cloud_lists.PUBLIC_LIMIT:
        raise Failure("invalid")
    try:
        data = json.loads(content)
    except (ValueError, RecursionError):
        raise Failure("invalid") from None
    items = data.get("data") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise Failure("invalid")
    facts: dict[str, dict[str, Any]] = {}
    for item in items[: cloud_lists.NAMES_MAX]:
        if isinstance(item, dict) and isinstance(item.get("id"), str) and MODEL_NAME.fullmatch(item["id"]):
            facts[item["id"]] = cloud_lists.said_by(item)
    whole = data.get("has_more") is not True and len(items) <= cloud_lists.NAMES_MAX
    return Names(sorted(facts), {name: said for name, said in facts.items() if said}, whole)
