"""The Wallet & passwords page's routes (round 06, W7; design section 7).

The PC's own signed-in page only. The model never calls these routes, and the phone has none of
them. A secret goes in and never comes out: no answer carries a password, a username, a card number,
a security code or a passphrase. Lists come from Wallet.list_items() and Wallet.deleted(), which hold
masks only. Errors are the Wallet's fixed texts (wallet.py) or the few texts below, which never
repeat what was typed.

After an unlock, a setup and every item change, the held values are registered for masking
(wallet_session.register). A lock drops them and keeps their masks a while (wallet_session.locked,
review L1). Lockdown does not pause this page: it pauses only the model's use of the Wallet (design
decision 9).

More ways to open the Wallet (1.2 chunk two): a recovery key and Windows Hello (wallet.py, the
slots in wallet_slots.py, the provider in wallet_hello.py). The one exception to "never comes out"
is the answer that makes a recovery key: it carries the new key's text, once, for the person to
print or write down. No other answer, and no Activity row, ever carries it again."""

from __future__ import annotations

import asyncio
import contextlib
import re
from collections.abc import Awaitable, Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request

from bot_shell import (
    lockdown,
    wallet,
    wallet_clipboard,
    wallet_hello,
    wallet_import,
    wallet_memory,
    wallet_session,
    wallet_site,
)
from bot_shell.secure_store import dpapi
from bot_shell.wallet import IDLE_DEFAULT, KINDS, Wallet, WalletLocked

# The protection of the Wallet's file (Windows DPAPI). A test replaces it; nothing else does.
PROTECT: Callable[..., bytes] = dpapi
# Windows Hello on this PC (wallet_hello.Provider). Tests replace it with a scripted fake; every
# test starts with one that is never set up (tests/conftest.py), so no test reaches Windows.
HELLO: Any = wallet_hello.Provider()
# Windows Hello's held copy of the key, protected for this process only (wallet_memory). Tests replace it.
MEMORY: tuple[Callable[[bytes], bytes], Callable[[bytes], bytes]] = (
    wallet_memory.protect,
    wallet_memory.unprotect,
)
# A limit as typed: whole units, or up to two decimals ("100", "100.5", "100.50").
AMOUNT = re.compile(r"[0-9]{1,8}(?:\.[0-9]{1,2})?")
IDLE_MINUTES = range(1, 61)
LOCKED_CODE = "wallet_locked"
SETUP_CHOICE = "Choose a master passphrase, or choose this Windows account only."
AMOUNT_SHAPE = "Enter each limit as an amount, such as 100.00."
AMOUNT_RANGE = "A limit is from 0.01 to 10000000.00."  # wallet.MAX_MINOR; a fixed text, for the page's table.
SITE_SHAPE = "Type each site as just its name, such as github.com."
INVALID = "Invalid request"
CONFIRM_DELETE = "Confirm before this item moves to Recently deleted."
CONFIRM_PURGE = "Confirm before this item is deleted for good."
CONFIRM_ASIDE = "Confirm before a new Wallet is started."
NEW_PHRASE = "Enter the new passphrase, or choose to remove it."
KIND_FIELDS = "Choose a kind of item and fill in its fields."
IDLE_RANGE = "Choose an idle time from 1 to 60 minutes."
COPY_FIELD = "Choose the username, the password or the code to copy."
RECOVERY_KEY_FIELD = "Type your recovery key."
HELLO_CHOICE = "Choose on or off."
HELLO_MODE = "Choose how Windows Hello works."


def open_wallet(store: Any, listener: Any = None) -> Wallet:
    """The Wallet of this profile folder (the folder that holds the store). The host makes one
    (web.create_app): the model's tools and this page share it, so a lock or an unlock is
    one state for both."""
    vault = Wallet(
        Path(store.path).absolute().parent, protect=PROTECT, listener=listener, memory=MEMORY
    )
    # No held copy for Windows Hello under lockdown: none is made, and one there goes (install()).
    vault.hold_allowed = lambda: not lockdown.active()
    return vault


def locked_as_code[T](call: Callable[[], T]) -> T:
    """Runs a Wallet call. A locked Wallet answers with a code the page acts on: it shows the
    unlock sheet, whatever the person was doing."""
    try:
        return call()
    except WalletLocked as exc:
        locked = WalletLocked(str(exc))
        locked.code = LOCKED_CODE  # A fixed local identifier (web.py's error handler sends it).
        raise locked from None


def minor(value: Any) -> int | None:
    """A limit typed as an amount, in minor units (cents). Blank means no limit."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not AMOUNT.fullmatch(value.strip()):
        raise HTTPException(400, AMOUNT_SHAPE)
    cents = int((Decimal(value.strip()) * 100).to_integral_value())
    if not 1 <= cents <= wallet.MAX_MINOR:
        raise HTTPException(400, AMOUNT_RANGE)
    return cents


def typed_sites(fields: dict[str, Any]) -> dict[str, Any]:
    """An item's fields with each site that was pasted as a page's address ("https://github.com/login")
    as its host, read by the rule the address bar is read by (wallet_site.page_host). The Wallet
    itself still takes exact hosts only, and refuses anything else."""
    sites = fields.get("sites")
    if not isinstance(sites, list):
        return fields

    def host(site: Any) -> Any:
        if not isinstance(site, str) or "/" not in site:
            return site
        try:
            return wallet_site.page_host(site)
        except wallet.WalletError:
            raise HTTPException(400, SITE_SHAPE) from None

    return fields | {"sites": [host(site) for site in sites]}


def text_or_none(value: Any) -> str | None:
    """A typed passphrase or code: blank is none; anything but text is an invalid request."""
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise HTTPException(400, INVALID)
    return value


def confirmed(data: dict[str, Any], message: str) -> None:
    if data.get("confirm") is not True:
        raise HTTPException(400, message)


def state_view(vault: Wallet, hello_available: bool = False) -> dict[str, Any]:
    """Booleans only: whether a Wallet exists and is open, what protects it, whether it waits for
    a new passphrase after a recovery unlock, which other ways open it, and whether Windows Hello is
    set up on this PC."""
    state = vault.status()
    return {
        "exists": state["exists"],
        "unlocked": state["unlocked"],
        "passphrase": state["passphrase"],
        "recovering": state["recovering"],
        "recovery": state["recovery"],
        "hello": state["hello"],
        "hello_mode": state["hello_mode"],
        "hello_blocked": state["hello_blocked"],
        "hello_ready": state["hello_ready"],
        "recovery_lost": state["recovery_lost"],
        "hello_damaged": state["hello_damaged"],
        "hello_available": bool(hello_available),
    }


def view(vault: Wallet, hello_available: bool = False) -> dict[str, Any]:
    """What the page draws: state_view, and the settings while it is open (not while recovering).
    Never a value."""
    answer = state_view(vault, hello_available)
    if answer["unlocked"] and not answer["recovering"]:
        answer["settings"] = locked_as_code(vault.settings)
        answer["limits_ready"] = locked_as_code(vault.limits_ready)
        answer |= locked_as_code(vault.sign_in)
    return answer


def items_view(vault: Wallet) -> dict[str, Any]:
    return {
        "items": locked_as_code(lambda: vault.list_items(all_items=True)),
        "deleted": locked_as_code(vault.deleted),
    }


def install(
    app: FastAPI,
    vault: Wallet,
    *,
    authorize: Callable[[Request], None],
    body: Callable[[Request], Awaitable[dict[str, Any]]],
    clipboard: wallet_clipboard.Keeper | None = None,
) -> None:
    app.state.wallet = vault  # The one Wallet of this profile folder, for the host's own calls.
    # Lockdown ends Windows Hello's quick unlock: a held copy of the key goes, and none is made while
    # it lasts (open_wallet). The passphrase opens the Wallet next.
    lockdown.on_change(lambda on: vault.forget_quick_unlock() if on else None)
    keeper = clipboard or wallet_clipboard.Keeper()
    app.state.wallet_copies = keeper  # The one pending copy (and, in tests, its timer).

    def sync() -> None:
        # The held values follow the Wallet's items: after an unlock and after every item change.
        wallet_session.register(vault)

    # Whether Windows Hello is set up on this PC, as last asked. Asking may start a process and take
    # seconds, so only Sign-in and recovery, the page that shows it, asks (GET /api/wallet?hello=1).
    seen = {"hello": False}

    async def hello_check() -> None:
        try:
            seen["hello"] = bool(await asyncio.to_thread(HELLO.available))
        except Exception:  # Not set up, as far as the page is concerned.
            seen["hello"] = False

    def view_now() -> dict[str, Any]:
        return view(vault, seen["hello"])

    async def threaded(call: Callable[[], Any]) -> Any:
        # scrypt and Windows Hello's prompt block: they run in a thread (as an import does).
        return await asyncio.to_thread(locked_as_code, call)

    @app.get("/api/wallet")
    async def wallet_status(request: Request) -> dict[str, Any]:
        """The whole view, at once, with Windows Hello as last asked. "?hello=1" asks Windows first."""
        authorize(request)
        if request.query_params.get("hello") == "1":
            await hello_check()
        return view_now()

    @app.get("/api/wallet/state")
    async def wallet_state(request: Request) -> dict[str, Any]:
        """The page's idle poll: whether it is open, without refreshing the idle timer (only the
        page's own calls refresh it, so polling never keeps the Wallet unlocked)."""
        authorize(request)
        return state_view(vault, seen["hello"])

    @app.post("/api/wallet/setup")
    async def wallet_setup(request: Request) -> dict[str, Any]:
        """A new Wallet, open at once: a master passphrase, or this Windows account only."""
        authorize(request)
        data = await body(request)
        windows_only = data.get("windows_only") is True
        phrase = data.get("passphrase")
        if (windows_only and phrase is not None) or (
            not windows_only and not isinstance(phrase, str)
        ):
            raise HTTPException(400, SETUP_CHOICE)
        passphrase = None if windows_only else phrase

        def create() -> None:
            vault.setup(
                passphrase=passphrase,
                currency=data.get("currency", "USD"),
                per_purchase=minor(data.get("per_purchase")),
                monthly=minor(data.get("monthly")),
                idle_seconds=IDLE_DEFAULT,
            )

        await threaded(create)
        sync()
        return view_now()

    @app.post("/api/wallet/set-aside")
    async def wallet_set_aside(request: Request) -> dict[str, Any]:
        """A Wallet that can't be opened makes room for a new one (Wallet.set_aside): its files are
        renamed in the profile folder, never deleted. Refused while it is open."""
        authorize(request)
        confirmed(await body(request), CONFIRM_ASIDE)
        hello = vault.hello_credential()
        locked_as_code(vault.set_aside)
        wallet_session.locked()
        await asyncio.to_thread(keeper.clear_now)  # A copied value goes, as with a lock.
        if hello is not None:
            with contextlib.suppress(Exception):  # Windows forgets the old Wallet's key; it opens nothing here now.
                await asyncio.to_thread(HELLO.forget, hello)
        return view_now()

    @app.post("/api/wallet/unlock")
    async def wallet_unlock(request: Request) -> dict[str, Any]:
        authorize(request)
        passphrase = text_or_none((await body(request)).get("passphrase"))
        await threaded(lambda: vault.unlock(passphrase))
        sync()
        return view_now()

    @app.post("/api/wallet/lock")
    async def wallet_lock(request: Request) -> dict[str, Any]:
        authorize(request)
        await body(request)
        vault.lock()
        wallet_session.locked()  # The values go; the masks stay a while (review L1).
        keeper.clear_now()  # A copied value goes with the lock (the listener does this too).
        return view_now()

    @app.post("/api/wallet/passphrase")
    async def wallet_passphrase(request: Request) -> dict[str, Any]:
        """Sets, changes or removes the master passphrase. Removal is said out loud: "remove": true."""
        authorize(request)
        data = await body(request)
        current = text_or_none(data.get("current"))
        if data.get("remove") is True:
            new = None
        else:
            new = data.get("new")
            if not isinstance(new, str) or not new:
                raise HTTPException(400, NEW_PHRASE)
        hello = vault.hello_credential()
        await threaded(lambda: vault.change_passphrase(current, new))
        if hello is not None and vault.hello_credential() is None:
            # Removing the passphrase removed Windows Hello's record: Windows forgets this Wallet's key too.
            with contextlib.suppress(Exception):  # The record is gone; the key alone opens nothing.
                await asyncio.to_thread(HELLO.forget, hello)
        return view_now()

    # ---- More ways to open the Wallet (1.2 chunk two): a recovery key and Windows Hello ----
    # Making a recovery key and turning Windows Hello on take the passphrase typed in that very request
    # (wallet._typed): never a recent check and never Windows Hello.

    @app.post("/api/wallet/recovery-key")
    async def wallet_recovery_key(request: Request) -> dict[str, Any]:
        """A new recovery key, replacing any earlier one, for the passphrase typed in this request
        (without it, the answer is the code "wallet_passphrase"). Its text is in this answer and
        nowhere else, ever."""
        authorize(request)
        passphrase = text_or_none((await body(request)).get("passphrase"))
        # An "always" Windows Hello is kept by one more Hello prompt (the Wallet's key changes).
        key = await threaded(lambda: vault.make_recovery_key(passphrase, HELLO))
        sync()
        return {"recovery_key": key} | view_now()

    @app.post("/api/wallet/unlock-recovery")
    async def wallet_unlock_recovery(request: Request) -> dict[str, Any]:
        """Opens the Wallet with its recovery key; only a new passphrase or Lock work next."""
        authorize(request)
        typed = (await body(request)).get("recovery_key")
        if not isinstance(typed, str) or not typed.strip():
            raise HTTPException(400, RECOVERY_KEY_FIELD)
        await threaded(lambda: vault.unlock_with_recovery(typed))
        sync()
        return view_now()

    @app.post("/api/wallet/reset-passphrase")
    async def wallet_reset_passphrase(request: Request) -> dict[str, Any]:
        """After a recovery unlock: the new master passphrase. The Wallet gets a new key and file id,
        so the used recovery key and Windows Hello stop working (Windows forgets the Hello key)."""
        authorize(request)
        new = (await body(request)).get("new")
        if not isinstance(new, str) or not new:
            raise HTTPException(400, NEW_PHRASE)
        await threaded(lambda: vault.reset_passphrase(new, HELLO))
        sync()
        return view_now()

    @app.post("/api/wallet/hello")
    async def wallet_hello_switch(request: Request) -> dict[str, Any]:
        """Windows Hello on (the passphrase typed in this request, then Windows' own prompt) or off
        (nothing asked)."""
        authorize(request)
        data = await body(request)
        enabled = data.get("enabled")
        if type(enabled) is not bool:
            raise HTTPException(400, HELLO_CHOICE)
        if enabled:
            passphrase = text_or_none(data.get("passphrase"))
            mode = data.get("mode", "always")  # The owner's default: Hello opens it at any time.
            if mode not in wallet.HELLO_MODES:
                raise HTTPException(400, HELLO_MODE)
            await threaded(lambda: vault.enable_hello(HELLO, passphrase, mode))
        else:
            # Off changes the Wallet's key in every mode (a damaged entry too): the passphrase typed here.
            passphrase = text_or_none(data.get("passphrase"))
            await threaded(lambda: vault.disable_hello(HELLO, passphrase))
        return view_now()

    @app.post("/api/wallet/hello-mode")
    async def wallet_hello_mode(request: Request) -> dict[str, Any]:
        """ "Ask for my passphrase when Foldmate starts": "session" on, "always" off. The passphrase
        typed in this request; to "always", Windows' prompt once more."""
        authorize(request)
        data = await body(request)
        mode = data.get("mode")
        if mode not in wallet.HELLO_MODES:
            raise HTTPException(400, HELLO_MODE)
        passphrase = text_or_none(data.get("passphrase"))
        await threaded(lambda: vault.set_hello_mode(HELLO, passphrase, mode))
        return view_now()

    @app.post("/api/wallet/unlock-hello")
    async def wallet_unlock_hello(request: Request) -> dict[str, Any]:
        """Windows Hello's quick unlock, while it is ready (hello_ready)."""
        authorize(request)
        await body(request)
        await threaded(lambda: vault.unlock_with_hello(HELLO))
        sync()
        return view_now()

    @app.post("/api/wallet/confirm-hello")
    async def wallet_confirm_hello(request: Request) -> dict[str, Any]:
        """Windows Hello instead of typing the passphrase again, for Copy password, Copy code and Show
        code only (wallet.confirm_with_hello)."""
        authorize(request)
        await body(request)
        await threaded(lambda: vault.confirm_with_hello(HELLO))
        return {"confirmed": True}

    @app.get("/api/wallet/items")
    async def wallet_items(request: Request) -> dict[str, Any]:
        authorize(request)
        return items_view(vault)

    @app.post("/api/wallet/items")
    async def wallet_add(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        kind, fields = data.get("kind"), data.get("fields")
        if not isinstance(kind, str) or kind not in KINDS or not isinstance(fields, dict):
            raise HTTPException(400, KIND_FIELDS)
        handle = locked_as_code(lambda: vault.add(kind, typed_sites(fields)))
        sync()
        return {"handle": handle} | items_view(vault)

    @app.post("/api/wallet/items/{handle}")
    async def wallet_edit(handle: str, request: Request) -> dict[str, Any]:
        """Changes the fields sent and keeps the rest: a secret left out is kept as it is."""
        authorize(request)
        fields = (await body(request)).get("fields")
        if not isinstance(fields, dict):
            raise HTTPException(400, KIND_FIELDS)
        locked_as_code(lambda: vault.update(handle, typed_sites(fields)))
        sync()
        return items_view(vault)

    @app.post("/api/wallet/items/{handle}/delete")
    async def wallet_delete(handle: str, request: Request) -> dict[str, Any]:
        authorize(request)
        confirmed(await body(request), CONFIRM_DELETE)
        locked_as_code(lambda: vault.delete(handle))
        sync()
        return items_view(vault)

    @app.post("/api/wallet/items/{handle}/restore")
    async def wallet_restore(handle: str, request: Request) -> dict[str, Any]:
        authorize(request)
        await body(request)
        locked_as_code(lambda: vault.restore(handle))
        sync()
        return items_view(vault)

    @app.post("/api/wallet/items/{handle}/purge")
    async def wallet_purge(handle: str, request: Request) -> dict[str, Any]:
        authorize(request)
        confirmed(await body(request), CONFIRM_PURGE)
        locked_as_code(lambda: vault.purge(handle))
        sync()
        return items_view(vault)

    @app.post("/api/wallet/items/{handle}/code")
    async def wallet_code(handle: str, request: Request) -> dict[str, Any]:
        """A login's current two-factor code and its seconds left, for Show code (WALLETTOTP). The
        page's own view: the code is never sent to the model, and the key never leaves the host.
        It asks what Copy code asks (review L6): a POST, as Copy is, and the master passphrase
        typed within the last two minutes; when it is older, the answer is the code
        "wallet_passphrase" and the page asks for it. "auto": the box reading the next code by
        itself, which is no use of the Wallet and never keeps it unlocked."""
        authorize(request)
        data = await body(request)
        passphrase = text_or_none(data.get("passphrase"))
        auto = data.get("auto") is True and passphrase is None

        def code() -> dict[str, Any]:
            if passphrase is not None:
                try:
                    vault.confirm_passphrase(passphrase)
                except wallet.WalletError as exc:
                    if str(exc) == wallet.PHRASE_WRONG:  # Copy's words say nothing was copied.
                        raise wallet.WalletError(wallet.PHRASE_WRONG_SHOW) from None
                    raise
            with vault.untouched() if auto else contextlib.nullcontext():
                return vault.totp_view(handle)

        return await threaded(code)

    @app.post("/api/wallet/items/{handle}/copy")
    async def wallet_copy(handle: str, request: Request) -> dict[str, Any]:
        """Copy password or Copy username (PWFILL): the host puts the value on the clipboard itself
        and clears it after 30 seconds (wallet_clipboard.py). The answer says what was copied, never
        the value. A password needs the master passphrase typed within the last two minutes; when
        it is older, the answer is the code "wallet_passphrase" and the page asks for it. A
        two-factor code asks the same way (WALLETTOTP)."""
        authorize(request)
        data = await body(request)
        field = data.get("field")
        if field not in wallet.COPY_FIELDS:
            raise HTTPException(400, COPY_FIELD)
        passphrase = text_or_none(data.get("passphrase"))
        if field in ("password", "totp_code") and passphrase is not None:
            await threaded(lambda: vault.confirm_passphrase(passphrase))
        secret = locked_as_code(lambda: vault.secret_for(handle, field, purpose="copy"))
        await asyncio.to_thread(keeper.copy, secret)
        return {"copied": field, "clear_seconds": wallet_clipboard.CLEAR_SECONDS}

    @app.post("/api/wallet/limits")
    async def wallet_limits(request: Request) -> dict[str, Any]:
        authorize(request)
        data = await body(request)
        currency = data.get("currency")
        per_purchase, monthly = minor(data.get("per_purchase")), minor(data.get("monthly"))
        # The day limit (W5): sent by the page; left out, the saved one is kept.
        day = {"daily": minor(data.get("daily"))} if "daily" in data else {}
        locked_as_code(
            lambda: vault.set_limits(
                currency=currency, per_purchase=per_purchase, monthly=monthly, **day
            )
        )
        return view_now()

    @app.post("/api/wallet/idle")
    async def wallet_idle(request: Request) -> dict[str, Any]:
        authorize(request)
        minutes = (await body(request)).get("minutes")
        if type(minutes) is not int or minutes not in IDLE_MINUTES:
            raise HTTPException(400, IDLE_RANGE)
        locked_as_code(lambda: vault.set_idle(minutes * 60))
        return view_now()

    @app.post("/api/wallet/purchase-check")
    async def wallet_purchase_check(request: Request) -> dict[str, Any]:
        """On needs nothing. Off needs the passphrase and the typed words (design 4.7)."""
        authorize(request)
        data = await body(request)
        enabled = data.get("enabled")
        passphrase = text_or_none(data.get("passphrase"))
        typed = text_or_none(data.get("confirm"))
        await threaded(
            lambda: vault.set_purchase_check(enabled, passphrase=passphrase, confirm=typed)
        )
        return view_now()

    @app.post("/api/wallet/full-access-no-ask")
    async def wallet_no_ask(request: Request) -> dict[str, Any]:
        """The user's opt-out: on needs the passphrase, off needs nothing (wallet.py)."""
        authorize(request)
        data = await body(request)
        enabled = data.get("enabled")
        passphrase = text_or_none(data.get("passphrase"))
        await threaded(lambda: vault.set_full_access_no_ask(enabled, passphrase=passphrase))
        return view_now()

    @app.get("/api/wallet/health")
    async def wallet_health(request: Request) -> dict[str, Any]:
        """The password check: weak and reused logins, as flags and counts (wallet.py health)."""
        authorize(request)
        return locked_as_code(vault.health)

    @app.get("/api/wallet/activity")
    async def wallet_activity(request: Request) -> dict[str, Any]:
        """The newest rows first. A row has a handle, a field kind, a host and an outcome: no value."""
        authorize(request)
        return {"rows": locked_as_code(vault.activity)}

    # Import from a browser (PWIMPORT): the file's bytes in, counts and a token out.
    @app.post("/api/wallet/import/review")
    async def wallet_import_review(request: Request) -> dict[str, Any]:
        """A browser's exported passwords, as the file's bytes. The answer has counts and a token
        only; the new logins are held for 10 minutes."""
        authorize(request)
        if request.headers.get("content-type", "").split(";")[0].strip() != (
            "application/octet-stream"
        ):
            raise HTTPException(415, "Upload the file's bytes")
        # The cap is the boundary's (web.py reads at most MAX_BYTES here); review() checks it too.
        data = await request.body()
        answer = await asyncio.to_thread(locked_as_code, lambda: wallet_import.review(vault, data))
        asyncio.get_running_loop().call_later(
            wallet_import.TTL_SECONDS, wallet_import.discard, answer["token"]
        )
        return answer

    @app.post("/api/wallet/import/discard")
    async def wallet_import_discard(request: Request) -> dict[str, Any]:
        """Cancel: the held review's rows go now, not at its expiry. An unknown token is fine."""
        authorize(request)
        token = (await body(request)).get("token")
        if not isinstance(token, str):
            raise HTTPException(400, INVALID)
        wallet_import.discard(token)
        return {"ok": True}

    @app.post("/api/wallet/import/apply")
    async def wallet_import_apply(request: Request) -> dict[str, Any]:
        """Adds a reviewed import (its token, once) to the Wallet in one write."""
        authorize(request)
        token = (await body(request)).get("token")
        if not isinstance(token, str):
            raise HTTPException(400, INVALID)
        added = await asyncio.to_thread(locked_as_code, lambda: wallet_import.apply(vault, token))
        sync()
        return {"added": added}
