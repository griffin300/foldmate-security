"""Import logins from a browser's exported passwords (round 06, PWIMPORT).

Chrome, Edge and Firefox export their saved logins as a CSV file with a header row. This module
reads that file on this PC. review() parses it, checks every row the way the Wallet would store
it, and returns counts only. The new logins wait in host memory under a one-time token until
apply() adds them in one Wallet write, or until they expire (10 minutes), the Wallet locks, or the
token is discarded. Nothing is logged, and no error text repeats a value.

The held rows are plain strings: they are not Wallet items yet, so there is no Wallet Secret for
them. The export itself holds every password in plain text; the page tells the person to delete it.
"""

from __future__ import annotations

import csv
import io
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from bot_shell.wallet import LOCKED, Wallet, WalletError, WalletLocked, checked
from bot_shell.wallet_site import page_host

MAX_BYTES = 5 * 1024 * 1024  # The export file, as it is read.
MAX_ROWS = 5000  # Data rows read from one file; a longer file is refused, not cut short.
TTL_SECONDS = 600  # A review that is not applied in 10 minutes is dropped.
COLUMNS = ("url", "username", "password")  # The header must name all three, in any order.
SKIPPED = ("not_https", "not_public", "no_password", "too_long", "duplicate_in_file")
NOT_EXPORT = "That file isn't a password export from Chrome, Edge or Firefox."
TOO_BIG = "That file is larger than 5 MiB. Nothing was read."
TOO_MANY = "That file has more than 5,000 rows. Nothing was read."
GONE = "That import is no longer open. Choose the file again."

_LOCK = threading.Lock()


@dataclass
class _Held:
    wallet: Wallet
    rows: list[tuple[str, str, str]]  # (site, username, password), as the Wallet will store them.
    expires: float


_HELD: dict[str, _Held] = {}


class _Skip(Exception):
    """A row left out for one of SKIPPED's reasons."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _now() -> float:
    return time.monotonic()


LABEL_CHARS = 80  # The Wallet's longest label (wallet._label): a longer host is cut for its label.


def _fields(site: str, username: str, password: str) -> dict[str, Any]:
    label = site if len(site) <= LABEL_CHARS else site[: LABEL_CHARS - 1] + "\u2026"
    return {"label": label, "sites": [site], "username": username, "password": password}


def _read(data: bytes) -> list[tuple[str, str, str]]:
    """The rows of an export as (url, username, password), in file order. The header is found by
    name, so the columns can come in any order and Chrome's extra columns are ignored."""
    if len(data) > MAX_BYTES:
        raise WalletError(TOO_BIG)
    rows: list[tuple[str, str, str]] = []
    columns: list[int] | None = None
    try:
        reader = csv.reader(io.StringIO(data.decode("utf-8-sig"), newline=""))
        for cells in reader:
            if not any(cell.strip() for cell in cells):
                continue
            if columns is None:
                names = [cell.strip().lower() for cell in cells]
                if not all(name in names for name in COLUMNS):
                    raise WalletError(NOT_EXPORT)
                columns = [names.index(name) for name in COLUMNS]
                continue
            if len(rows) == MAX_ROWS:
                raise WalletError(TOO_MANY)
            rows.append(tuple(cells[at] if at < len(cells) else "" for at in columns))
    except (UnicodeDecodeError, csv.Error):
        raise WalletError(NOT_EXPORT) from None
    if columns is None:
        raise WalletError(NOT_EXPORT)
    return rows


def _site(url: str) -> str:
    """The exact public host an https page address names (the Wallet's own rule for a site)."""
    scheme, separator, _rest = url.partition("://")
    if not separator or scheme.lower() != "https":
        raise _Skip("not_https")
    try:
        return page_host(url)
    except WalletError:
        raise _Skip("not_public") from None


def review(wallet: Wallet, data: bytes) -> dict[str, Any]:
    """Reads an exported file against the unlocked Wallet and holds its new logins under a token.
    Returns counts and the token only: no site, username or password. A locked Wallet refuses at
    once; a previous review is dropped."""
    forget()
    keys = wallet.login_keys()  # Raises WalletLocked first: a locked Wallet reads nothing.
    room = wallet.room()
    skipped = dict.fromkeys(SKIPPED, 0)
    seen: set[tuple[str, str]] = set()
    new: list[tuple[str, str, str]] = []
    existing = 0
    for url, username, password in _read(data):
        try:
            if password == "":
                raise _Skip("no_password")
            site = _site(url.strip())
            item = checked("login", _fields(site, username, password))
        except _Skip as skip:
            skipped[skip.reason] += 1
            continue
        except WalletError:  # A field the Wallet can't store (too long, or a control character).
            skipped["too_long"] += 1
            continue
        key = (site, item["username"])
        if key in seen:  # The first row of a host and username wins.
            skipped["duplicate_in_file"] += 1
            continue
        seen.add(key)
        if key in keys:
            existing += 1
        else:
            new.append((site, item["username"], password))
    token = secrets.token_urlsafe(16)
    with _LOCK:
        _HELD[token] = _Held(wallet, new, _now() + TTL_SECONDS)
    # A lock while the file was read cleared the held reviews before this one was held: look
    # again now (outside _LOCK: a lock's listener takes it), and drop it if the Wallet locked.
    if not wallet.unlocked:
        discard(token)
        raise WalletLocked(LOCKED)
    return {
        "logins": len(new),
        "existing": existing,
        "skipped": skipped,
        "room": room,
        "token": token,
    }


def apply(wallet: Wallet, token: str) -> int:
    """Adds the held logins in one write and spends the token. Logins that now exist are skipped,
    and no more than the Wallet's room is added. Returns how many were added."""
    if not wallet.unlocked:
        raise WalletLocked(LOCKED)
    with _LOCK:
        held = _HELD.pop(token, None)
    if held is None or held.wallet is not wallet or _now() > held.expires:
        if held is not None:
            held.rows.clear()
        raise WalletError(GONE)
    try:
        keys = wallet.login_keys()
        fresh = [row for row in held.rows if (row[0], row[1]) not in keys][: wallet.room()]
        if not fresh:
            return 0
        return wallet.add_many("login", [_fields(*row) for row in fresh])
    finally:
        held.rows.clear()


def discard(token: str) -> None:
    """Drops one held review: its time ran out, or the page asked. Its rows go with it."""
    with _LOCK:
        held = _HELD.pop(token, None)
    if held is not None:
        held.rows.clear()


def forget() -> None:
    """Drops every held review. The Wallet's lock calls it (web.py), so no value stays."""
    with _LOCK:
        held = list(_HELD.values())
        _HELD.clear()
    for item in held:
        item.rows.clear()
