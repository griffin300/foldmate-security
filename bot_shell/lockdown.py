"""Local-only lockdown (the user's request, 2026-10-02: "a button with local only lockdown mode
that cuts all web access").

While it's on, Foldmate opens no connection off this PC. Web research, the private browser,
downloads (models, engines, packages, Tor), online connectors, cloud models, update checks and
opening links in the browser are refused with one plain message each, and never done another way.
PC commands and desktop control are paused: they act as the person, so a command or a click
could reach the network (the user's choice). So are OpenCode and MCP programs that run on Windows as the
person. Chat with the local model, OpenCode and MCP programs in network-off containers, and the
loopback-only developer API keep working. A Code-tab
project linked to a cloud model pauses (code_cloud.py): its OpenCode tasks are refused before they
start, and its gateway route refuses anything that would reach the provider.

Off by default. The choice is kept in the encrypted profile (shell_meta "local-lockdown"), so a
restart honours it before anything connects (``load`` runs in create_app, before startup).
The service side (stopping the private web containers and the phone listeners) follows through
``on_change``.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from bot_shell import i18n
from bot_shell.store import StateError, Store

KEY = "local-lockdown"
log = logging.getLogger(__name__)


class LockdownError(StateError):
    """A refusal while lockdown is on: nothing was sent, and nothing is tried another way."""

    code = "local_lockdown"


# One plain message per feature, each in the page's language (literal calls: i18n_check reads them).
REFUSALS: dict[str, Callable[[], Exception]] = {
    "web": lambda: i18n.error(
        LockdownError,
        "lockdown.web",
        "Local-only lockdown is on, so web research is off. Nothing was sent. Turn it off in Settings & tools to use it.",
    ),
    "browser": lambda: i18n.error(
        LockdownError,
        "lockdown.browser",
        "Local-only lockdown is on, so the private browser is off. Nothing was opened. Turn it off in Settings & tools to use it.",
    ),
    "downloads": lambda: i18n.error(
        LockdownError,
        "lockdown.downloads",
        "Local-only lockdown is on, so downloads are off. Nothing was fetched. Turn it off in Settings & tools to download.",
    ),
    "connectors": lambda: i18n.error(
        LockdownError,
        "lockdown.connectors",
        "Local-only lockdown is on, so online connectors are off. Nothing was sent; connectors on this computer still work.",
    ),
    "cloud": lambda: i18n.error(
        LockdownError,
        "lockdown.cloud",
        "Local-only lockdown is on, so this bot's cloud model is off. Nothing was sent; nothing switches to another model.",
    ),
    "updates": lambda: i18n.error(
        LockdownError,
        "lockdown.updates",
        "Local-only lockdown is on, so update checks are off.",
    ),
    "links": lambda: i18n.error(
        LockdownError,
        "lockdown.links",
        "Local-only lockdown is on, so links don't open in your browser. Copy the link if you need it.",
    ),
    "phone": lambda: i18n.error(
        LockdownError,
        "lockdown.phone",
        "Local-only lockdown is on, so phone access is off.",
    ),
    "desktop": lambda: i18n.error(
        LockdownError,
        "lockdown.desktop",
        "Local-only lockdown is on, so PC commands and desktop control are paused. Nothing was run. Turn it off in Settings & tools to use them.",
    ),
    # Round 06, Wallet W4 (USER DECISION 9: only the model's use pauses). English in the other
    # locales until translated (the catalog's rule for a new key).
    "wallet": lambda: i18n.error(
        LockdownError,
        "lockdown.wallet",
        "Local-only lockdown is on, so the Wallet is paused. Nothing was filled or read. Turn it off in Settings & tools to use it.",
    ),
    # Office on this PC (OFFICEXL, office_live.py): every tool it offers is refused here.
    "office": lambda: i18n.error(
        LockdownError,
        "lockdown.office",
        "Local-only lockdown is on, so Office on this computer is paused. Nothing was opened or changed. Turn it off in Settings & tools to use it.",
    ),
}

_active = False
_listeners: list[Callable[[bool], Awaitable[None] | None]] = []
_serial: tuple[asyncio.AbstractEventLoop, asyncio.Lock] | None = None


def active() -> bool:
    """Whether lockdown is on. Every egress point checks this (through ``refuse``)."""
    return _active


def refuse(feature: str) -> None:
    """Raise the feature's LockdownError while lockdown is on; nothing otherwise."""
    if _active:
        raise REFUSALS[feature]()


def saved(store: Store) -> bool:
    with store.db() as db:
        row = db.execute("SELECT value FROM shell_meta WHERE key=?", (KEY,)).fetchone()
    return bool(row) and row[0] == "on"


def load(store: Store) -> bool:
    """The saved choice, at start (create_app): set before anything else connects."""
    global _active
    _active = saved(store)
    return _active


def on_change(callback: Callable[[bool], Awaitable[None] | None]) -> Callable[[], None]:
    """Run ``callback(on)`` after each change (for example: stop or offer to restart the
    private web containers and the phone listeners). Returns a function that removes it."""
    _listeners.append(callback)

    def remove() -> None:
        if callback in _listeners:
            _listeners.remove(callback)

    return remove


async def change(store: Store, on: Any) -> dict[str, Any]:
    """Turn lockdown on or off: saved first, so refusals start at once, then the listeners.
    A listener's failure is reported, never undoes the change (lockdown stays as asked)."""
    global _active
    if type(on) is not bool:
        raise StateError("Choose on or off")
    with store.db() as db:
        db.execute("INSERT OR REPLACE INTO shell_meta VALUES (?,?)", (KEY, "on" if on else "off"))
    _active = on
    problems: list[str] = []
    async with serial():  # After the previous change's listeners, never interleaved.
        for callback in list(_listeners):
            try:
                result = callback(on)
                if inspect.isawaitable(result):
                    await result
            except Exception as exc:  # A listener never blocks the switch; its failure is shown.
                log.warning("Lockdown listener failed: %s", type(exc).__name__)
                problems.append(str(exc)[:300] or type(exc).__name__)
    return view() | ({"problems": problems} if problems else {})


def serial() -> asyncio.Lock:
    """One change's listeners at a time (Inspector's review, 2026-10-02): a quick on then off
    can't interleave stopping the private web stack with starting it again. The switch itself
    is never held up: it is saved and in force before this is awaited."""
    global _serial
    loop = asyncio.get_running_loop()
    if _serial is None or _serial[0] is not loop:
        _serial = (loop, asyncio.Lock())
    return _serial[1]


def view() -> dict[str, Any]:
    return {"local_lockdown": _active}
