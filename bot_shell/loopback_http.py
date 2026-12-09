"""One TLS context for Foldmate's own HTTP clients (2026-10-02).

httpx builds a new SSL context, loading certifi's whole certificate bundle, for every client it
creates: about 0.25 s each on Windows, measured, and Foldmate made one or more per model step (the
context check, the reply, each web or browser tool call). It is the same default context
httpx would build (certifi's bundle, the platform's defaults), made once and shared, so nothing
about what is verified changes. The model server and the private web service are plain HTTP on
loopback anyway.
"""

from __future__ import annotations

import functools
import importlib.util
import ssl
import sys
from typing import Any

import certifi
import httpx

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


def model_client(**options: Any) -> httpx.AsyncClient:
    """client(), for requests to the local model server only: a request the server dropped
    before answering is sent once more (ResendDropped)."""
    options.setdefault("trust_env", False)
    transport = ResendDropped(verify=tls(), trust_env=False)
    return httpx.AsyncClient(verify=tls(), transport=transport, **options)
