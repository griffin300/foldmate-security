"""Fill login from the Alt+right-click menu (round 06, PWFILL part 1).

The person Alt+right-clicks a login field in their browser. Before Assist's panel shows, the host
asks the desktop helper what is under the pointer (its read-only ``wallet_target`` op: the window,
whether it is a browser the Wallet fills in, the site in its address bar by the Wallet's https-only,
exact-host rule, and the login fields there). Then the panel shows, besides what it shows today:

- up to five rows "Fill login for {host}", one per live login bound to exactly that host, told
  apart by their labels (the Wallet never shows a username), when the Wallet is unlocked;
- one row "Unlock Wallet to fill" when a Wallet exists and is locked; it opens the Wallet sheet's
  unlock in Foldmate's window, and the person Alt+right-clicks again afterwards;
- nothing at all otherwise: no Wallet, not a browser, not https, no login bound to that exact
  host, or not a login field. Then the panel is exactly as it was, and with no Wallet the helper
  is not even asked.

A row runs only through the Wallet's own fill: the same worker op as the model's fills
(``wallet_fill``), which reads the address bar again right before each value and refuses another
host, finds the field again by its role, name key and rectangle, and here also refuses a password
for a field that is not a password field (and a username for one that is). No model and no
conversation are involved, so approvals and Full access (which are about the model) don't apply;
the Wallet's own rules (site binding, the idle lock) do. Under lockdown nothing is typed (Assist's
rule A5): the hook is off, and a menu opened before it was turned on fills nothing either
(Assist.wallet_fill; REVNIGHT L3, as Ctrl+Alt+P's Fill). Each fill is recorded in the
Wallet's activity as "filled", as a model's fill is (an older build refuses an outcome it doesn't
know; no value), marks the field for the picture masks, and the held values keep masking it
(wallet_session). A field in a frame of another site is refused (desktop_worker.foreign_frame).

A row's id is random, works once, and ends with the request (ROW_SECONDS at most). The panel gets
ids, labels and the host, never a handle or a value. Errors reach the panel as fixed codes.
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from bot_shell import wallet_session, wallet_site
from bot_shell.store import StateError
from bot_shell.wallet import MAX_ITEMS, WalletError, WalletLocked

MAX_ROWS = 5
ROW_SECONDS = 120.0  # A menu's rows work this long after the click.
PROBE_SECONDS = 3.0  # The menu waits at most this long for the helper; then it shows without rows.
FIELD_ROLES = frozenset({"Edit"})
MAX_RECT = 1 << 20


class MenuError(Exception):
    """A refused fill, as a fixed code the panel shows in the person's language."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class Menu:
    """The Wallet part of one Alt+right-click: what was under the pointer, and its rows."""

    kind: str  # "fill" (a login's password field), "code" (a one-time code box) or "unlock"
    site: str
    window: dict[str, Any]  # hwnd, pid, app: the browser window the fields are in.
    password: dict[str, Any] | None  # None for a code box.
    username: dict[str, Any] | None
    rows: dict[str, dict[str, str]] = field(default_factory=dict)  # row id: handle, label
    created: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)
    code: dict[str, Any] | None = None  # The one-time code box, for kind "code" (WALLETTOTP).

    def view(self) -> dict[str, Any]:
        """What the panel shows: the kind, the host and each row's id and label. No handle."""
        return {
            "kind": self.kind,
            "site": self.site,
            "rows": [{"row": key, "label": row["label"]} for key, row in self.rows.items()],
        }


def _field(value: Any) -> dict[str, Any] | None:
    """A field as wallet_target sent it: an Edit, a name key, four whole numbers."""
    if not isinstance(value, dict) or set(value) != {"role", "name", "rect"}:
        return None
    rect = value["rect"]
    if (
        value["role"] not in FIELD_ROLES
        or not isinstance(value["name"], str)
        or not value["name"].startswith("sha256:")
        or len(value["name"]) > 80
        or not isinstance(rect, list)
        or len(rect) != 4
        or any(type(number) is not int or abs(number) > MAX_RECT for number in rect)
    ):
        return None
    return {"role": value["role"], "name": value["name"], "rect": list(rect)}


class WalletMenu:
    """One per host (web.py): the helper's question at Alt+right-click, and the rows' fills."""

    def __init__(
        self,
        desktop: Any,
        wallet: Any,
        *,
        loop: Callable[[], asyncio.AbstractEventLoop | None] = lambda: None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.desktop, self.wallet, self.loop, self.clock = desktop, wallet, loop, clock

    # ---- at Alt+right-click ------------------------------------------------------------------
    def probe(self, x: int, y: int) -> Menu | None:
        """From the hook's thread: the menu's Wallet part, or None. Bounded by PROBE_SECONDS; any
        failure is no row (the panel shows as it does today)."""
        loop = self.loop()
        if loop is None or not loop.is_running():
            return None
        with contextlib.suppress(RuntimeError):
            if asyncio.get_running_loop() is loop:
                return None  # Never block the host's own loop on itself.
        try:
            future = asyncio.run_coroutine_threadsafe(self.read(x, y), loop)
        except RuntimeError:
            return None
        try:
            return future.result(PROBE_SECONDS)
        except Exception:
            # Not cancelled: a cancel mid-request would end the helper. The late answer is dropped.
            return None

    async def read(self, x: Any, y: Any) -> Menu | None:
        if type(x) is not int or type(y) is not int:
            return None
        try:
            if not self.wallet.exists():
                return None  # No Wallet: the helper isn't asked, and the menu is as today.
        except Exception:
            return None
        try:
            found = await self.desktop.worker({"op": "wallet_target", "x": x, "y": y})
        except StateError:
            return None
        if not isinstance(found, dict) or found.get("found") is not True:
            return None
        password, username = _field(found.get("password")), found.get("username")
        username = None if username is None else _field(username)
        code = None if found.get("code") is None else _field(found.get("code"))
        hwnd, pid, app = found.get("hwnd"), found.get("pid"), found.get("app")
        if (
            (password is None) == (code is None)  # Exactly one: a login's password or a code box.
            or (found.get("password") is not None and password is None)
            or (found.get("code") is not None and code is None)
            or (code is not None and username is not None)
            or (found.get("username") is not None and username is None)
            or type(hwnd) is not int
            or type(pid) is not int
            or not isinstance(app, str)
        ):
            return None
        try:
            site = wallet_site.exact_site(found.get("site"))
        except WalletError:
            return None
        window = {"hwnd": hwnd, "pid": pid, "app": app}
        now = self.clock()
        if not self.wallet.unlocked:
            return Menu("unlock", site, window, password, username, created=now, code=code)
        try:
            found_logins = self.wallet.logins_for(site, MAX_ITEMS)
        except WalletError:
            return None
        # A code box offers the logins that hold a two-factor key; a password field, every login.
        logins = [row for row in found_logins if code is None or row.get("has_code") is True]
        logins = logins[:MAX_ROWS]
        if not logins:
            return None
        rows = {
            secrets.token_urlsafe(12): {"handle": row["handle"], "label": str(row["label"])[:80]}
            for row in logins
        }
        kind = "fill" if code is None else "code"
        return Menu(kind, site, window, password, username, rows=rows, created=now, code=code)

    # ---- a row's click -----------------------------------------------------------------------
    def _take(self, menu: Menu, row: Any) -> str:
        """The row's handle, once: a row works one time and only while fresh."""
        with menu.lock:
            entry = menu.rows.pop(row, None) if isinstance(row, str) else None
            if menu.kind not in ("fill", "code") or entry is None:
                raise MenuError("wallet_expired")
            if self.clock() - menu.created > ROW_SECONDS:
                menu.rows.clear()
                raise MenuError("wallet_expired")
            menu.rows.clear()  # One fill per menu: Alt+right-click again for another.
            return entry["handle"]

    def _audit(self, handle: str, field_name: str, site: str, outcome: str) -> None:
        with contextlib.suppress(WalletError):
            self.wallet.record(handle, field_name, site, outcome)

    async def fill(self, menu: Menu, row: Any) -> dict[str, Any]:
        """Fills the username field (when one was found and the login has a username), then the
        password field, each through wallet_fill's own checks. Refusals: MenuError codes."""
        handle = self._take(menu, row)
        if not self.wallet.unlocked:
            raise MenuError("wallet_locked")
        try:
            item = self.wallet.target(handle)
        except WalletError:
            raise MenuError("wallet_expired") from None
        if item["kind"] != "login" or not wallet_site.bound_to(menu.site, item["sites"]):
            self._audit(handle, "totp_code" if menu.kind == "code" else "password", menu.site, "unbound")
            raise MenuError("wallet_unbound")
        if menu.kind == "code":
            # One code, into the code box only: the same checks and the same audit as a password.
            if menu.code is None:
                raise MenuError("wallet_failed")
            value = self._value(handle, "totp_code", missing_ok=False)
            await self._one(menu, handle, "totp_code", value, menu.code)
            with contextlib.suppress(WalletError):
                self.wallet.note_use(handle)
            return {"filled": ["totp_code"], "site": menu.site}
        filled: list[str] = []
        if menu.username is not None:
            value = self._value(handle, "username", missing_ok=True)
            if value is not None:
                await self._one(menu, handle, "username", value, menu.username)
                filled.append("username")
        value = self._value(handle, "password", missing_ok=False)
        await self._one(menu, handle, "password", value, menu.password)
        filled.append("password")
        with contextlib.suppress(WalletError):
            self.wallet.note_use(handle)
        return {"filled": filled, "site": menu.site}

    def _value(self, handle: str, field_name: str, *, missing_ok: bool) -> str | None:
        try:
            return str(self.wallet.secret_for(handle, field_name, purpose="fill").use())
        except WalletLocked:
            raise MenuError("wallet_locked") from None
        except WalletError:
            if missing_ok:
                return None  # No username saved for this login: the password alone.
            raise MenuError("wallet_failed") from None

    async def _one(
        self, menu: Menu, handle: str, field_name: str, value: str, target: dict[str, Any]
    ) -> None:
        window = menu.window
        request: dict[str, Any] = {
            "op": "wallet_fill",
            "hwnd": window["hwnd"],
            "expected": {"pid": window["pid"], "app": window["app"]},
            "site": menu.site,
            "value": value,
            "role": target["role"],
            "name": target["name"],
            "rect": list(target["rect"]),
            "password_field": field_name == "password",
        }
        value = ""
        key = wallet_session.field_key(
            window["hwnd"], window["pid"], target["role"], target["name"], target["rect"]
        )
        try:
            await self.desktop.worker(request)
        except StateError as exc:
            said = str(exc)
            if "nothing was" not in said:  # Not the helper's own refusal: some may be typed.
                wallet_session.mark_field(key)
            if said == SITE_CHANGED:
                self._audit(handle, field_name, menu.site, "refused:page")
                raise MenuError("wallet_site_changed") from None
            raise MenuError("wallet_failed") from None
        except BaseException:
            wallet_session.mark_field(key)
            raise
        finally:
            request.pop("value", None)  # The request keeps no value after the call.
        wallet_session.mark_field(key)
        # "filled", as a model's fill: an older build refuses an outcome it doesn't know.
        self._audit(handle, field_name, menu.site, "filled")


# The helper's refusal when the address bar shows another host (desktop_worker.FILL_MISMATCH).
SITE_CHANGED = "The address bar shows a different site, so nothing was filled."
