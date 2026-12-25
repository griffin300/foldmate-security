"""One TLS context for Foldmate's own HTTP clients (2026-10-02).

httpx builds a new SSL context, loading certifi's whole certificate bundle, for every client it
creates: about 0.25 s each on Windows, measured, and Foldmate made one or more per model step (the
context check, the reply, each web or browser tool call). It is the same default context
httpx would build (certifi's bundle, the platform's defaults), made once and shared, so nothing
about what is verified changes. The model server and the private web service are plain HTTP on
loopback anyway.
"""

from __future__ import annotations

import contextlib
import functools
import importlib.util
import json
import ssl
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, TypeVar

import certifi
import httpx

from bot_shell import awake

if importlib.util.find_spec("sniffio") is None:
    # Not installed (trio's): httpcore's 8 imports of it per request each searched the path (W610).
    sys.modules["sniffio"] = None  # type: ignore[assignment]


@functools.cache
def tls() -> ssl.SSLContext:
    """httpx's default verification context (trust_env off: certifi's bundle), built once."""
    return ssl.create_default_context(cafile=certifi.where())


def client(**options: Any) -> httpx.AsyncClient:
    """An httpx.AsyncClient with the shared TLS context; every other option as given. The
    environment's proxy settings never apply unless a caller asks (Inspector's review)."""
    options.setdefault("trust_env", False)
    return httpx.AsyncClient(verify=tls(), **options)


class ResendDropped(httpx.AsyncHTTPTransport):
    """Sends a request once more when the server closed the connection before answering it.

    Measured 2026-10-06 (docs/SPEED_VS_LMSTUDIO_2026-10-02.md): the second request on a kept-alive
    connection to a freshly loaded llama-server was dropped without a response in 7 of 14 fresh
    servers: the server had closed that connection. Its log shows the dropped request never
    reached the model, and the same request sent once more, on a new connection, was answered
    every time. The context check sends three requests on one connection before each reply.
    Nothing had been answered, so nothing was streamed or run: sending it again is safe for the
    model server's own requests (a reply, or reading its template, tokens or settings). Only
    those use this; a tool or web request never does, since sending one twice could repeat what
    it does. Once only; a drop after the answer began is never resent."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        try:
            return await super().handle_async_request(request)
        except httpx.RemoteProtocolError:
            if not isinstance(request.stream, httpx.ByteStream):
                raise  # A body that can't be read twice is never resent.
            return await super().handle_async_request(request)


# ---- RECOVER (1.1.77): an engine that is gone comes back under the request that needs it --------------------------------
# Every request to the local model server goes through model_client(): chat, companions, the chat bar and the phone
# (LocalModel), OpenCode (the gateway) and programs (the developer API). engine_keeper.py, set by the host while it runs,
# starts an engine again that hung, crashed or was ended; what is here lets a request wait for it and go once more.
class Engine:
    """What the requests and the keeper tell each other. ``back`` is None without a keeper: nothing changes then."""

    def __init__(self) -> None:
        self.back: Callable[[], Awaitable[bool]] | None = None  # Waits for the engine to run again; False: it isn't gone.
        self.restarts = 0  # How often the keeper started it again.
        self.restarting = False
        self.asked: dict[object, float] = {}  # Each reply being asked for, and when the server last said anything to it.

    async def again(self, before: int) -> bool:
        """After a request failed: whether to send it once more, since the engine was gone and runs again. ``before``:
        ``restarts`` when it was sent. An engine that stopped twice raises its own words (ModelFailure)."""
        if self.restarts != before:
            return True  # Started again for another request meanwhile.
        return self.back is not None and await self.back()

    def silent(self) -> float:
        """Seconds since the server last said anything to any reply that is being asked for; 0 with none."""
        return awake.now() - max(self.asked.values()) if self.asked else 0.0


ENGINE = Engine()
# ModelFailure's kinds (manager.failure) that an engine which stopped can end in: checked, never taken for granted.
MAYBE_GONE = frozenset({"stopped", "unknown", "loading", "timeout", "incomplete"})
REPLIES = ("/chat/completions", "/v1/completions")
SAYS = ("content", "reasoning_content", "tool_calls", "text")

Reply = TypeVar("Reply")


async def answered(ask: Callable[[], Awaitable[Reply]]) -> Reply:
    """One reply of the local model, asked again from its start when the engine stopped in the middle of it and was
    started again (InferenceQueue). Nothing it had asked for ran: a step's tools run after its reply is whole."""
    while True:
        before = ENGINE.restarts
        try:
            return await ask()
        except ValueError as exc:  # A StateError; manager.failure gives it a kind, or none for a reason it doesn't know.
            if getattr(exc, "kind", "unknown") not in MAYBE_GONE or not await ENGINE.again(before):
                raise


def _event(line: bytes) -> dict[str, Any] | None:
    if not line.startswith(b"data:"):
        return None
    try:
        found = json.loads(line[5:])
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def _says(event: dict[str, Any]) -> bool:
    """Whether this piece of a reply has any of its words, thinking or calls in it (progress and numbers have not)."""
    choices = event.get("choices")
    first = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
    delta = first.get("delta") or first.get("message") or first
    return isinstance(delta, dict) and any(delta.get(name) for name in SAYS)


class _Reply(httpx.AsyncByteStream):
    """A reply as it streams. Until its first word, an engine that stops costs nothing: the same request goes to the engine
    that was started again, and what it says follows here. Later it ends as a broken connection, which every caller already
    takes for a reply that isn't whole (LocalModel asks again, OpenCode repeats its step)."""

    def __init__(self, transport: ModelTransport, request: httpx.Request, response: httpx.Response, before: int) -> None:
        self.transport, self.request, self.response, self.before = transport, request, response, before
        self.streams = "text/event-stream" in response.headers.get("content-type", "")

    async def __aiter__(self) -> AsyncIterator[bytes]:
        said, rest = False, b""
        while True:
            try:
                async for chunk in self.response.stream:  # type: ignore[union-attr]
                    ENGINE.asked[self] = awake.now()
                    if self.streams and (not said or b'"error"' in chunk):
                        *lines, rest = (rest + chunk).split(b"\n")
                        events = [event for event in map(_event, lines) if event is not None]
                        # Strata's server outlives its engine and says so in the reply itself.
                        if any(event.get("error") and not event.get("choices") for event in events):
                            if await ENGINE.again(self.before):
                                raise httpx.ReadError("The engine stopped in the middle of its reply", request=self.request)
                        said = said or any(map(_says, events))
                    elif not self.streams:
                        said = True
                    yield chunk
                return
            except (httpx.NetworkError, httpx.RemoteProtocolError, httpx.ReadTimeout):
                if said or not await ENGINE.again(self.before):
                    raise
            with contextlib.suppress(Exception):
                await self.response.aclose()
            rest, self.before = b"", ENGINE.restarts
            self.response = await self.transport.once(self.request)

    async def aclose(self) -> None:
        ENGINE.asked.pop(self, None)
        await self.response.aclose()


class ModelTransport(ResendDropped):
    """The way to the local model server: ResendDropped, and a server that is gone is waited for (Engine)."""

    async def once(self, request: httpx.Request) -> httpx.Response:
        """The server's answer; asked again after it was started again, when it was gone before it answered."""
        while True:
            before = ENGINE.restarts
            try:
                response = await super().handle_async_request(request)
            except (httpx.NetworkError, httpx.RemoteProtocolError, httpx.TimeoutException):
                if not isinstance(request.stream, httpx.ByteStream) or not await ENGINE.again(before):
                    raise
                continue
            if response.status_code < 500 or not request.url.path.endswith(REPLIES) or not await ENGINE.again(before):
                return response
            await response.aclose()  # Strata's server without its engine: it runs again.

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or not request.url.path.endswith(REPLIES):
            return await self.once(request)
        waiting, before = object(), ENGINE.restarts
        ENGINE.asked[waiting] = awake.now()
        try:
            response = await self.once(request)
        finally:
            ENGINE.asked.pop(waiting, None)
        reply = _Reply(self, request, response, max(before, ENGINE.restarts))
        ENGINE.asked[reply] = awake.now()
        return httpx.Response(response.status_code, headers=response.headers, stream=reply, extensions=response.extensions)


def model_client(**options: Any) -> httpx.AsyncClient:
    """client(), for requests to the local model server only: a request the server dropped
    before answering is sent once more (ResendDropped), and an engine that stopped is waited for
    (ModelTransport)."""
    options.setdefault("trust_env", False)
    transport = ModelTransport(verify=tls(), trust_env=False)
    return httpx.AsyncClient(verify=tls(), transport=transport, **options)
