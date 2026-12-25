"""WALLETBROWSER (1.1.74; the owner, 2026-12-05: "let it handle sign ins"; and 2026-11-04: "the browser can use the
cards and logins stored in the vault? If not it should"): a sign-in field in Foldmate's own browser, filled from the
person's Wallet.

The model asks with browser_request_action(action="wallet_fill", value="username" | "password" | "totp_code", or
"password <handle>" when several logins fit). The browser service checks the field (a password only into a password
box, a name or code never into one, never a card or file field) and that the page is https, and queues the approval
with the page's host. Once it is approved (its card in Ask and Approve for me; Full access runs it, except in a turn
that read instruction-like text), the host picks the Wallet login bound to exactly that host (no subdomains) and sends
its value with the approval over the loopback admin channel (web.browser_decide). The model, the chat, the approval
store and this module's return to anything but that one request never hold it: the browser masks it from every read
(private entries), and the Wallet's audit row says only which field was filled on which host. Card numbers never go
this way: a payment keeps the Wallet's own purchase card.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from bot_shell import wallet_site
from bot_shell.store import StateError

FIELDS = ("username", "password", "totp_code")
UNAVAILABLE = "The Wallet isn't available here."
LOCKED = "Unlock the Wallet first."
NOT_HTTPS = "A Wallet fill needs an https page; nothing was filled."
NONE_HERE = (
    "No Wallet login is saved for {host}; nothing was filled. Hand the sign-in to the person (desktop_hand_over), "
    "or ask them to save a login for this site in the Wallet."
)
SEVERAL = (
    "Several Wallet logins are saved for {host}; nothing was filled. Say which with the value \"{field} <handle>\": "
    "{logins}."
)
SEVERAL_SHOWN = 8  # At most this many of them are named (each its handle and its masked label).
UNBOUND = "That Wallet login isn't saved for {host}; nothing was filled."
NOT_LOGIN = "That Wallet item isn't a login; nothing was filled."
BAD_VALUE = "A Wallet fill names its field: username, password or totp_code (optionally followed by a handle)."
HANDLE = re.compile(r"[A-Za-z0-9_-]{4,80}")


def requested(value: Any) -> tuple[str, str | None]:
    """The field the model named, and the Wallet handle it chose, if any."""
    parts = value.split() if isinstance(value, str) else []
    if not 1 <= len(parts) <= 2 or parts[0] not in FIELDS or (len(parts) == 2 and not HANDLE.fullmatch(parts[1])):
        raise StateError(BAD_VALUE)
    return parts[0], parts[1] if len(parts) == 2 else None


def page_host(intent: dict[str, Any]) -> str:
    """The https host the browser approved this fill on: the intent's host, which must be its page's."""
    url = intent.get("url")
    host = intent.get("host")
    parts = urlsplit(url) if isinstance(url, str) else None
    if parts is None or parts.scheme != "https" or not isinstance(host, str) or (parts.hostname or "").lower() != host:
        raise StateError(NOT_HTTPS)
    return host


def login_for(wallet: Any, host: str, field: str, handle: str | None) -> str:
    """The handle of the one Wallet login bound to exactly this host (the one named, if any)."""
    from bot_shell.wallet import WalletError

    try:
        if handle is not None:
            item = wallet.target(handle)
            if item["kind"] != "login":
                raise StateError(NOT_LOGIN)
            if not wallet_site.bound_to(host, item["sites"]):
                audit(wallet, handle, field, host, "unbound")
                raise StateError(UNBOUND.format(host=host))
            return handle
        found = [
            row
            for row in wallet.list_items(all_items=True)
            if row.get("kind") == "login" and wallet_site.bound_to(host, row.get("bound_sites") or [])
        ]
    except WalletError as exc:
        raise StateError(str(exc)) from None
    if not found:
        raise StateError(NONE_HERE.format(host=host))
    if len(found) > 1:
        # Named here: wallet_list only knows the page on the PC's screen, not the one in this browser.
        logins = ", ".join(f"{row['handle']} ({row.get('label') or 'no name'})" for row in found[:SEVERAL_SHOWN])
        raise StateError(SEVERAL.format(host=host, field=field, logins=logins))
    return found[0]["handle"]


def secret(wallet: Any, intent: dict[str, Any]) -> tuple[str, str, str, str]:
    """(value, handle, field, host) for one approved Wallet fill, or a StateError saying why nothing was filled. The
    value is for the one loopback request that carries it, never kept."""
    from bot_shell.wallet import WalletError

    if wallet is None:
        raise StateError(UNAVAILABLE)
    if not wallet.unlocked:
        raise StateError(LOCKED)
    field, chosen = requested(intent.get("value"))
    host = page_host(intent)
    handle = login_for(wallet, host, field, chosen)
    try:
        value = wallet.secret_for(handle, field, purpose="fill").use()
    except WalletError as exc:
        raise StateError(str(exc)) from None
    return value, handle, field, host


def audit(wallet: Any, handle: str, field: str, host: str, outcome: str) -> None:
    """The Wallet's audit row: what was filled where, never a value. One that can't be written changes nothing."""
    from bot_shell.wallet import WalletError

    try:
        wallet.record(handle, field, host, outcome)
    except (WalletError, StateError, ValueError):
        pass
