"""Wallet quick access (round 06, PWQUICK): Ctrl+Alt+P from any app opens the Wallet's logins in
Assist's overlay panel, without opening Foldmate.

The owner, 2026-10-25: "a clever way to make it a password manager app too", without making the
app busier. So no new window: the shortcut (assist_shell.Shell registers it as it registers
Assist's own) opens the Assist panel with a search box, the Wallet's logins (label, host and a
masked username, at most MAX_ROWS) and three actions per row:

- **Fill**, only when the browser in front when the shortcut was pressed is one the Wallet fills
  in, its address bar shows a plain https host bound to that login, and the page has a login field
  (the one with focus, or else its first password field). The desktop helper's read-only
  ``wallet_front`` op answers that before the panel takes the focus, and the fill itself is
  Alt+right-click's (wallet_menu.WalletMenu.fill): the same row taken once, the same checks (the
  bar read again before each value, the field found again, a password only into a password field,
  no field in a frame of another site), the same activity rows.
- **Copy password** and **Copy username**, through wallet_clipboard's Keeper (private formats,
  cleared after 30 seconds) and the Wallet's passphrase window: when it has passed, the answer is
  the code "wallet_passphrase" and the panel asks for the passphrase inline.

A locked Wallet shows its unlock in the panel (the Wallet's own backoff). No Wallet: the shortcut
does nothing. The panel gets row ids, labels, hosts and a fixed mask, never a handle or a value;
errors are fixed codes. Nothing here is logged. Closing the panel drops its request (and this
state with it); Foldmate's Lock and Quit clear every Assist request, and a Wallet lock closes the
popup. The person's own action: no model, no approval card. Under lockdown no input is sent
(Assist's rule A5), so Fill is neither offered nor done; copying stays (the Wallet's own rules
apply).
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from bot_shell import (
    lockdown,
    wallet,
    wallet_clipboard,
    wallet_menu,
    wallet_session,
    wallet_site,
)
from bot_shell.store import StateError
from bot_shell.wallet import WalletError, WalletLocked, WalletPhraseNeeded, WalletRecovering

MAX_ROWS = 8
QUERY_LIMIT = 100
USERNAME_MASK = "\u2022" * 8  # The same for every saved username: not even its length shows.
WAIT = re.compile(r"Wait ([0-9]{1,5}) seconds before trying the passphrase again\.")
# The Wallet's and the clipboard's fixed texts, as the codes the panel shows in its language.
CODES = {
    wallet.MSG_WRONG_UNLOCK: "wallet_wrong",
    wallet.MSG_NEEDS_PHRASE: "wallet_needs_phrase",
    wallet.PHRASE_WRONG: "wallet_phrase_wrong",
    wallet.PHRASE_AGAIN: "wallet_passphrase",
    wallet.PHRASE_AGAIN_CODE: "wallet_passphrase",
    wallet.LOCKED: "wallet_locked",
    wallet.IDLE_LOCKED: "wallet_locked",
    wallet.NO_ITEM: "wallet_expired",
    wallet.NO_PHRASE: "wallet_failed",
    # The file itself: no passphrase helps, so the panel sends the person to the Wallet's page.
    wallet.CORRUPT: "wallet_unreadable",
    wallet.UNREADABLE: "wallet_unreadable",
    wallet.WINDOWS: "wallet_unreadable",
    "This item has no value for that field.": "wallet_no_value",
    wallet_clipboard.BUSY: "clipboard_busy",
    wallet_clipboard.FAILED: "clipboard_failed",
    wallet_clipboard.WINDOWS_ONLY: "windows_only",
}


class QuickError(Exception):
    """A refusal as a fixed code (and, for the passphrase wait, its seconds). Never a value."""

    def __init__(self, code: str, status: int = 409, seconds: int | None = None) -> None:
        super().__init__(code)
        self.code, self.status, self.seconds = code, status, seconds

    def answer(self) -> JSONResponse:
        body: dict[str, Any] = {"code": self.code}
        if self.seconds is not None:
            body["seconds"] = self.seconds
        return JSONResponse(body, status_code=self.status)


def coded(exc: StateError) -> QuickError:
    """A Wallet or clipboard refusal as its code. Anything unknown is "wallet_failed"."""
    if isinstance(exc, WalletPhraseNeeded):
        return QuickError("wallet_passphrase")
    if isinstance(exc, WalletLocked):
        return QuickError("wallet_locked")
    if isinstance(exc, WalletRecovering):
        return QuickError("wallet_recovering")  # Opened with its recovery key: the new passphrase comes first.
    said = str(exc)
    waited = WAIT.fullmatch(said)
    if waited:
        return QuickError("wallet_wait", 429, int(waited.group(1)))
    return QuickError(CODES.get(said, "wallet_failed"))


@dataclass
class Front:
    """The browser in front when the shortcut was pressed (desktop_worker.wallet_front)."""

    site: str
    window: dict[str, Any]  # hwnd, pid, app
    password: dict[str, Any] | None
    username: dict[str, Any] | None
    code: dict[str, Any] | None = None  # The focused one-time code box, when it is one (WALLETTOTP).


@dataclass
class Quick:
    """One popup: what was in front, and its rows' ids. Memory only; it goes with the request."""

    front: Front | None
    created: float
    rows: dict[str, str] = field(default_factory=dict)  # row id: handle
    ids: dict[str, str] = field(default_factory=dict)  # handle: row id
    filled: bool = False  # One fill per popup, as one per Alt+right-click menu.
    lock: threading.Lock = field(default_factory=threading.Lock)

    def row_id(self, handle: str) -> str:
        with self.lock:
            found = self.ids.get(handle)
            if found is None:
                found = secrets.token_urlsafe(12)
                self.ids[handle], self.rows[found] = found, handle
            return found

    def handle(self, row: Any) -> str:
        with self.lock:
            found = self.rows.get(row) if isinstance(row, str) else None
        if found is None:
            raise QuickError("wallet_expired")
        return found


class QuickAccess:
    """One per host (web.py): the shortcut's press, the popup's list, unlock, copy and fill."""

    def __init__(
        self,
        vault: Any,
        keeper: wallet_clipboard.Keeper,
        assist: Any,
        *,
        menu: wallet_menu.WalletMenu | None = None,
        loop: Callable[[], asyncio.AbstractEventLoop | None] = lambda: None,
    ) -> None:
        self.wallet, self.keeper, self.assist = vault, keeper, assist
        self.menu, self.loop = menu, loop
        # assist_shell.attach: the shortcut is registered again once a Wallet is set up.
        self.changed: Callable[[], Any] | None = None

    def clock(self) -> float:
        # The fill's freshness is wallet_menu's (ROW_SECONDS on its clock).
        return self.menu.clock() if self.menu is not None else time.monotonic()

    def exists(self) -> bool:
        try:
            return bool(self.wallet.exists())
        except Exception:
            return False

    # ---- the shortcut (the hotkey's worker thread) ---------------------------------------------
    def pressed(self) -> bool:
        """Ctrl+Alt+P: the popup, or nothing at all when there is no Wallet. True when shown."""
        try:
            if not self.wallet.status()["exists"]:  # status() also runs the idle lock first.
                return False
        except Exception:
            return False
        front = self.probe()
        self.assist.open_wallet_quick(Quick(front, created=self.clock()))
        return True

    def probe(self) -> Front | None:
        """The browser in front, bounded by wallet_menu.PROBE_SECONDS; any failure is no Fill."""
        loop = self.loop()
        if self.menu is None or loop is None or not loop.is_running():
            return None
        with contextlib.suppress(RuntimeError):
            if asyncio.get_running_loop() is loop:
                return None  # Never block the host's own loop on itself.
        try:
            future = asyncio.run_coroutine_threadsafe(self.read_front(), loop)
        except RuntimeError:
            return None
        try:
            return future.result(wallet_menu.PROBE_SECONDS)
        except Exception:
            return None  # Not cancelled: a cancel mid-request would end the helper.

    async def read_front(self) -> Front | None:
        if self.menu is None:
            return None
        try:
            found = await self.menu.desktop.worker({"op": "wallet_front"})
        except StateError:
            return None
        if not isinstance(found, dict) or found.get("found") is not True:
            return None
        hwnd, pid, app = found.get("hwnd"), found.get("pid"), found.get("app")
        if type(hwnd) is not int or type(pid) is not int or not isinstance(app, str):
            return None
        try:
            site = wallet_site.exact_site(found.get("site"))
        except WalletError:
            return None
        password = wallet_menu._field(found.get("password"))
        username = wallet_menu._field(found.get("username"))
        code = None if found.get("code") is None else wallet_menu._field(found.get("code"))
        if (
            (found.get("password") is not None and password is None)
            or (found.get("username") is not None and username is None)
            or (found.get("code") is not None and code is None)
            or (password is None and username is not None)
            or (code is not None and (password is not None or username is not None))
        ):
            # Not the shape the helper sends: no Fill, the site stays.
            password = username = code = None
        window = {"hwnd": hwnd, "pid": pid, "app": app[:60]}
        return Front(site, window, password, username, code)

    # ---- the Wallet's events (web.py's listener; any thread, maybe inside the Wallet's lock) ----
    def on_wallet(self, event: str) -> None:
        if event == "lock":
            with contextlib.suppress(Exception):
                self.assist.close_wallet_quick()  # A lock (by hand, idle, Quit) closes the popup.
        elif event == "unlock" and self.changed is not None:
            with contextlib.suppress(Exception):
                self.changed()  # A new Wallet: the shortcut may be registered now.

    # ---- the popup's calls ------------------------------------------------------------------------
    def view(self, quick: Quick, query: Any) -> dict[str, Any]:
        """The popup's list: this site's logins first, then the rest, filtered by label (as shown,
        masked) or host, at most MAX_ROWS. Or the Wallet's unlock while it is locked."""
        if not isinstance(query, str) or len(query) > QUERY_LIMIT:
            raise QuickError("invalid", 400)
        state = self.wallet.status()
        if not state["exists"]:
            raise QuickError("wallet_missing")
        site = quick.front.site if quick.front is not None else None
        locked = {"locked": True, "passphrase": state["passphrase"] is not False, "site": site}
        if not state["unlocked"]:
            return locked
        try:
            logins = self.wallet.quick_logins()
        except WalletLocked:
            return locked
        except WalletError as exc:
            raise coded(exc) from None
        wanted = query.strip().casefold()
        with quick.lock:
            can_fill = quick.front is not None and quick.front.password is not None
            can_fill = can_fill and not quick.filled and self.menu is not None
            can_fill = can_fill and not lockdown.active()
            can_code = quick.front is not None and quick.front.code is not None
            can_code = can_code and not quick.filled and self.menu is not None
            can_code = can_code and not lockdown.active()
        here: list[tuple[dict[str, Any], list[str], str, bool]] = []
        elsewhere: list[tuple[dict[str, Any], list[str], str, bool]] = []
        for login in logins:
            hosts = [str(host) for host in login["sites"]]
            label = str(login["label"])[:80]
            if wanted and wanted not in label.casefold() and not any(wanted in h for h in hosts):
                continue
            bound = site is not None and wallet_site.bound_to(site, hosts)
            (here if bound else elsewhere).append((login, hosts, label, bound))
        matched = here + elsewhere
        rows = [
            {
                "row": quick.row_id(login["handle"]),
                "label": label,
                "host": site if bound else (hosts[0] if hosts else ""),
                "username": USERNAME_MASK if login["username"] else "",
                "this_site": bound,
                "fill": bound and can_fill,
                "fill_code": bound and can_code and login.get("has_code") is True,
            }
            for login, hosts, label, bound in matched[:MAX_ROWS]
        ]
        return {
            "locked": False,
            "site": site,
            "rows": rows,
            "more": len(matched) > MAX_ROWS,
            "empty": not logins,
        }

    def unlock(self, passphrase: Any) -> None:
        """The Wallet's own unlock and backoff; then its values are held for masking, as after the
        sheet's unlock (wallet_web)."""
        if passphrase is not None and not isinstance(passphrase, str):
            raise QuickError("invalid", 400)
        if not self.exists():
            raise QuickError("wallet_missing")
        try:
            self.wallet.unlock(passphrase or None)
        except WalletError as exc:
            raise coded(exc) from None
        wallet_session.register(self.wallet)

    async def copy(
        self, quick: Quick, row: Any, field_name: Any, passphrase: Any
    ) -> dict[str, Any]:
        """Copy password or Copy username: the host writes the clipboard; the answer has no value."""
        if field_name not in wallet.COPY_FIELDS:
            raise QuickError("invalid", 400)
        if passphrase is not None and not isinstance(passphrase, str):
            raise QuickError("invalid", 400)
        handle = quick.handle(row)
        try:
            if field_name in ("password", "totp_code") and passphrase:
                await asyncio.to_thread(self.wallet.confirm_passphrase, passphrase)
            secret = self.wallet.secret_for(handle, field_name, purpose="copy")
            await asyncio.to_thread(self.keeper.copy, secret)
        except StateError as exc:
            raise coded(exc) from None
        return {"copied": field_name, "clear_seconds": wallet_clipboard.CLEAR_SECONDS}

    async def fill(
        self, identifier: str, quick: Quick, row: Any, field: Any = None
    ) -> dict[str, Any]:
        """Fill: Alt+right-click's fill (wallet_menu.WalletMenu.fill) with every one of its checks,
        for the browser that was in front. Once per popup. ``field`` is "password" (the default) or
        "code" for the focused one-time code box (WALLETTOTP)."""
        if field not in (None, "password", "code"):
            raise QuickError("invalid", 400)
        code = field == "code"
        handle = quick.handle(row)
        with quick.lock:
            front = quick.front
            ready = front is not None and (front.code if code else front.password) is not None
            if self.menu is None or not ready or lockdown.active():
                raise QuickError("wallet_no_fill")
            if quick.filled:
                raise QuickError("wallet_expired")
            quick.filled = True
        token = secrets.token_urlsafe(12)
        menu = wallet_menu.Menu(
            "code" if code else "fill",
            front.site,
            dict(front.window),
            None if code else dict(front.password),
            None if code or front.username is None else dict(front.username),
            rows={token: {"handle": handle, "label": ""}},
            created=quick.created,
            code=dict(front.code) if code else None,
        )
        # As the menu's row: the panel lets go of the focus, the browser gets it back.
        self.assist.overlay.handoff(identifier)
        try:
            return await self.menu.fill(menu, token)
        except wallet_menu.MenuError as exc:
            raise QuickError(exc.code) from None


# ---- the routes ------------------------------------------------------------------------------------
def install(
    app: FastAPI,
    quick_access: QuickAccess,
    assist: Any,
    *,
    authorize: Callable[[Request], None],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
) -> None:
    """The popup's calls, under /api/assist/ so the overlay's assist session works (assist.py A6)."""
    from bot_shell.assist import AssistError

    def allowed(request: Request) -> None:
        if assist.overlay.session_allowed(request):
            return
        authorize(request)

    def popup(data: dict[str, Any]) -> tuple[str, Quick]:
        identifier = str(data.get("id"))
        try:
            item = assist.requests.get(identifier)
        except AssistError:
            raise QuickError("expired", 404) from None
        if item.quick is None:
            raise QuickError("wallet_expired")
        return identifier, item.quick

    @app.post("/api/assist/wallet-quick/list")
    async def wallet_quick_list(request: Request) -> JSONResponse:
        allowed(request)
        data = await body(request)
        try:
            _identifier, quick = popup(data)
            return JSONResponse(quick_access.view(quick, data.get("query", "")))
        except QuickError as exc:
            return exc.answer()

    @app.post("/api/assist/wallet-quick/unlock")
    async def wallet_quick_unlock(request: Request) -> JSONResponse:
        allowed(request)
        data = await body(request)
        try:
            _identifier, quick = popup(data)
            await asyncio.to_thread(quick_access.unlock, data.get("passphrase"))
            return JSONResponse(quick_access.view(quick, ""))
        except QuickError as exc:
            return exc.answer()

    @app.post("/api/assist/wallet-quick/copy")
    async def wallet_quick_copy(request: Request) -> JSONResponse:
        allowed(request)
        data = await body(request)
        try:
            _identifier, quick = popup(data)
            return JSONResponse(
                await quick_access.copy(
                    quick, data.get("row"), data.get("field"), data.get("passphrase")
                )
            )
        except QuickError as exc:
            return exc.answer()

    @app.post("/api/assist/wallet-quick/fill")
    async def wallet_quick_fill(request: Request) -> JSONResponse:
        allowed(request)
        data = await body(request)
        try:
            identifier, quick = popup(data)
            return JSONResponse(
                await quick_access.fill(identifier, quick, data.get("row"), data.get("field"))
            )
        except QuickError as exc:
            return exc.answer()
