"""Web research through Tor: the person's switch for how web searches and page reads leave this PC
(2026-10-06; the chat bar's tools menu).

Off (the default since the owner's order of 2026-10-25): faster, directly, through the private
web service's direct route (app/research_route.py): search engines and websites then see this
PC's IP address and what is searched. On: through Tor. search_web, deep_research, read_url and
read_urls change, and since 2026-11-25 (the owner: "Follow the switch") so does browser_open: a
bot's research browser session takes the same route (a signed-in account session stays on Tor,
in the private web service). Model downloads, cloud models and coding tasks keep their own routes.
Lockdown refuses all of the web either way.

The choice is kept in the encrypted store's ``shell_meta`` (``research-route``; no schema
change), so it stays as the person left it: someone who turned Tor on keeps Tor. A setting that
can't be read, or isn't one of the two, keeps Tor, the more private route. A restored backup
starts from the default (direct) again. When the running web service has no direct route yet (an
older one), searches keep using Tor and the switch says so; nothing ever goes direct because Tor
failed.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sqlite3
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request

from bot_shell.store import StateError, Store, encode
from local_llama.hardware import port_owners
from mcp_bridge import web_address

KEY = "research-route"
WEB = frozenset({"search_web", "deep_research", "read_url", "read_urls"})
HEALTH = web_address.ENGINE + "/health"  # This run's service, read when it is asked (health_url).


def tor_on(store: Store | None) -> bool:
    """Whether searches go through Tor: only when the person turned it on. No saved choice is
    direct (the owner's order, 2026-10-25); anything unreadable or unexpected stays on Tor, the
    more private route, as before. No store (no profile to read; never the host) is Tor too."""
    if store is None:
        return True
    try:
        with store.db() as db:
            row = db.execute("SELECT value FROM shell_meta WHERE key=?", (KEY,)).fetchone()
        if row is None:
            return False  # No saved choice: direct.
        value = json.loads(row[0])
    except (StateError, OSError, ValueError, TypeError, sqlite3.Error):
        return True  # Anything unreadable is Tor.
    return not (isinstance(value, dict) and value.get("tor") is False)


def tor_chosen(store: Store | None) -> bool:
    """Whether the person turned private search on, as far as that can be read now. A locked profile is a no here, where
    ``tor_on`` says yes so that nothing goes direct meanwhile: Tor isn't started for someone who may never have asked."""
    if store is None:
        return False
    with contextlib.suppress(StateError, OSError, sqlite3.Error):
        with store.db() as db:
            db.execute("SELECT 1 FROM shell_meta WHERE key=?", (KEY,)).fetchone()
        return tor_on(store)
    return False


changed: Callable[[bool], None] | None = None  # The running host's (Startup.tor_changed): Tor connects at once.


def set_tor(store: Store, on: bool) -> None:
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (KEY, encode({"tor": on})))
    if changed is not None:
        changed(on)


# 2026-11-25: browser_open's session keeps the route it was opened on (the private web service's
# BrowserSession.route), so only the open asks for it; the service reads no route on the session's other calls.
# 1.1.77: those name the person's route too. It is what llama_stdio.ready measures the service by, and on "tor" every
# step after the open was refused while Tor's search engine was down, which a page opened Direct never uses.
BROWSER = "browser_"


def route_for(store: Store | None, tool: str) -> str:
    """The route a call asks for: direct only for the four web tools and the private browser's, with Tor not turned
    on."""
    return "direct" if (tool in WEB or tool.startswith(BROWSER)) and not tor_on(store) else "tor"


# BROWSERROUTE (1.1.64; bug review 2, BUG2-42): since 1.1.63 a research browser session takes the switch's route when it
# opens and keeps it, but its live card in the chat always said "Live · Private · Tor", on the default Direct route too.
# The route each session was opened on, kept in memory only (sessions end with the host): its card says Tor only then.
OPENED: dict[str, str] = {}
OPENED_KEEP = 64


def opened(session: str, route: str) -> None:
    """Note the route a private-browser session was opened on (router, browser_open)."""
    if route not in {"tor", "direct"} or not isinstance(session, str) or not session:
        return
    OPENED.pop(session, None)
    OPENED[session] = route
    while len(OPENED) > OPENED_KEEP:
        OPENED.pop(next(iter(OPENED)))


def opened_route(session: str) -> str:
    """The route a session was opened on: "tor", "direct", or "" when this host didn't open it."""
    return OPENED.get(session, "")


# BROWSERSWITCH (1.1.64; bug review 4, BUG4-01): a session keeps the route it was opened on, so after the person turned
# Web research through Tor on, a page opened Direct was still reused and its next steps were fetched Direct. With Tor on, a
# session this host didn't open on Tor is never used again: an open of the same page opens it anew (on Tor), and a step
# on it is refused with these words. With Tor off, a Tor session may carry on: more private than asked, never less.
SWITCHED = (
    "Web research through Tor was turned on after this page was opened, so this browser session isn't used any more. Open "
    "the page again with browser_open: it goes through Tor."
)


def stale(store: Store | None, session: Any) -> bool:
    """Whether Tor is on and this session wasn't opened on Tor by this host (BROWSERSWITCH)."""
    return isinstance(session, str) and tor_on(store) and opened_route(session) != "tor"


def route_file() -> Path:
    """Where the stdio adapter reads the choice: beside llama-server's mcp.json."""
    from local_llama import runtime  # The installed layout's folder, read when it's needed.

    return runtime.WORK / runtime.RESEARCH_ROUTE_FILE


def publish(store: Store | None) -> None:
    """Tell the stdio adapter (mcp_bridge/llama_stdio.py, which llama-server runs from mcp.json
    and which never opens the profile) the person's choice: {"tor": true|false}, nothing else.
    Written at start, on each change and each look at the switch, only into a folder that is
    already there. If it can't be written it is removed: the adapter reads no file as Tor."""
    path = route_file()
    if not path.parent.is_dir():
        return
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_text(json.dumps({"tor": tor_on(store)}), encoding="utf-8")
        os.replace(temporary, path)
    except OSError:
        for leftover in (temporary, path):
            with contextlib.suppress(OSError):
                leftover.unlink()


def health_url() -> str:
    return web_address.at(HEALTH.removesuffix("/health")) + "/health"


async def web_listening() -> bool:
    """Whether a program listens on the private web service's port, or it can't be told (not
    Windows). Nothing there: a connect would wait about 2 s on Windows before it is refused, and
    a turn, the composer's chips and Tools & integrations waited on that (W610)."""
    return await asyncio.to_thread(port_owners, urlsplit(health_url()).port) != set()


async def direct_available() -> bool | None:
    """Whether the running private web service has the direct route; None: not answering."""
    if not await web_listening():
        return None
    # HEALTH is plain http on loopback: there is no certificate to check. The default (verify on)
    # loads certifi in the client's constructor, about 230 ms on the event loop, at every look at
    # the switch; that held up each chat opened after the switch was read (PERF485).
    try:
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(3),
            verify=HEALTH.startswith("https://"),
        ) as client:
            health = (await client.get(health_url())).json()
    except (httpx.HTTPError, ValueError):
        return None
    return isinstance(health, dict) and health.get("direct_route") is True


def install(
    app: FastAPI,
    store: Store,
    *,
    authorize: Callable[[Request], None],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
    available: Callable[[], Awaitable[bool | None]] | None = None,
) -> None:
    """The switch's routes: the person's own session and CSRF token, like every setting."""

    async def view() -> dict[str, Any]:
        """The service is asked whether it can go direct only while Tor is off, the only time the
        answer is shown: the menu never waits on it otherwise."""
        on = tor_on(store)
        publish(store)  # Unlocked by now when the menu looks: the adapter sees the choice.
        if changed is not None:
            changed(tor_chosen(store))
        check = available or direct_available
        return {"tor": on, "direct_available": None if on else await check()}

    publish(store)  # At start: a locked profile reads as Tor until the menu looks again.

    @app.get("/api/research-route")
    async def research_route(request: Request) -> dict[str, Any]:
        authorize(request)
        return await view()

    @app.post("/api/research-route")
    async def save_research_route(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        if not isinstance(data, dict) or set(data) != {"tor"} or type(data["tor"]) is not bool:
            raise StateError('Send {"tor": true} or {"tor": false}')
        # ZDR1 (1.1.68, review CH67-04): Tor stays on while Zero data retention is on, so it never reads on while
        # searches go direct. Checked and saved with nothing awaited between.
        from bot_shell import zero_retention  # Here: zero_retention imports this module.

        zero_retention.keep_tor(store, data["tor"])
        set_tor(store, data["tor"])
        return await view()
