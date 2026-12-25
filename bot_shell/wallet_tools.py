"""The Wallet's two model tools (round 06, Wallet W4; design sections 2.1, 2.2, 3.3, 3.4, 6.1-6.3).

``wallet_list()`` and ``wallet_fill(element, handle, field)``, family ``wallet``. The model gets
handles, masked labels and yes or no. It never gets a value, and no argument can carry one: the
schema allows three keys and validate() refuses any other.

A fill runs in two steps. The check runs before any card, from the router's ``check`` hook: the
Wallet is unlocked; the item exists and is of the field's kind; the element is in the latest look,
is a text field and is named for the field (a password only into a password field); the window is
not a sensitive one; and the browser's address bar shows a site the item is bound to (wallet_site).
Nothing is typed. The fill runs after any approval and repeats the check. Then one worker request,
wallet_fill, carries the value for that request alone. The result, the audit row and the masks
never hold the value.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from bot_shell import (
    approval_modes,
    hidden_chars,
    i18n,
    room_records,
    screen_rules,
    wallet_purchase,
    wallet_session,
    wallet_site,
    wallet_words,
)
from bot_shell.desktop_worker import own_title, system_window
from bot_shell.router import Tool
from bot_shell.store import StateError, Store
from bot_shell.wallet import LIST_LIMIT, LOCKED, WalletError

LIST = "wallet_list"
FILL = "wallet_fill"
NAMES = frozenset({LIST, FILL})
FAMILY = "wallet"
# The fields the model may name (design 2.1). The Wallet's own names, as wallet.FIELDS has them.
FIELDS = (
    "username",
    "password",
    "totp_code",
    "email_code",  # MAILCODE (1.1.60): a code the site just emailed, read from the person's own mail connection.
    "card_number",
    "card_holder",
    "card_expiry",
    "card_cvc",
    "address_line1",
    "address_city",
    "address_postal",
    "address_country",
    "address_phone",
    "address_email",
)
KIND_OF = {
    "username": "login",
    "password": "login",
    "totp_code": "login",
    "email_code": "login",
    "card_number": "card",
    "card_holder": "card",
    "card_expiry": "card",
    "card_cvc": "card",
    "address_line1": "address",
    "address_city": "address",
    "address_postal": "address",
    "address_country": "address",
    "address_phone": "address",
    "address_email": "address",
}
CARD_FIELDS = frozenset({"card_number", "card_holder", "card_expiry", "card_cvc"})
WORD_LIST = {"card_cvc": "cvc"}  # The field's word list, where it is not named after the field.
RESULT_NAMES = {
    "username": "Username",
    "password": "Password",
    "totp_code": "One-time code",
    "email_code": "Code from email",
    "card_number": "Card number",
    "card_holder": "Card holder",
    "card_expiry": "Expiry",
    "card_cvc": "Security code",
    "address_line1": "Address line",
    "address_city": "City",
    "address_postal": "Postal code",
    "address_country": "Country",
    "address_phone": "Phone",
    "address_email": "Email",
}
TEXT_FIELD_ROLES = frozenset({"Edit", "ComboBox"})
HANDLE = re.compile(r"[0-9a-f]{32}")
MAX_ELEMENT = 500  # The schema's bound; a look holds at most 220 elements.
LIST_SECONDS = 600  # A listing approved once is allowed again for this long (as desktop_observe).
MAX_GRANTS = 64

NO_ARGS = "wallet_list takes no arguments."
# What the model's list says of an item (Wallet._entry); what only the person's own page shows stays out of it.
LIST_KEYS = ("handle", "kind", "label", "shown", "bound_sites", "has_code")
MORE_NO_PAGE = (
    "More items are saved than this list shows. Look at the page first, then call wallet_list again: "
    "the items for its site come first."
)
MORE_HERE = "More items are saved than this list shows. The items for this page's site come first."
FILL_ARGS = "wallet_fill takes an element number, a handle and a field, and never a value."
BAD_ELEMENT = "Choose an element number from the latest observation."
BAD_HANDLE = "Choose a Wallet item from wallet_list."
BAD_FIELD = "Choose one of the listed fields."
NO_WINDOW = "Observe a window first."
WINDOW_REFUSED = "Foldmate never fills in this window, so nothing was filled."
NOT_TEXT = "That is not a text field, so nothing was filled."
PICK_FIELD = "Pick the field this is for, or fill it yourself."
WRONG_KIND = "That field is not in this kind of item."
UNBOUND = "No Wallet item is bound to {host}. Add it in Wallet & passwords."
CARD_ASKS = "Card details always ask, even in Full access."
PAGE_CHANGED = (
    "The page changed while filling. Nothing more was filled: observe the screen again before "
    "the next step."
)
NEXT_STEP = "Call desktop_observe to see the result before acting again."
# W600: a list (a country, an expiry month) takes a Wallet value only by its typed first letters, and
# a code such as "US" picked the United Kingdom in a real 27B run. The result says so, never the value.
LIST_UNSET = (
    "This list doesn't show the Wallet's value: choose the option only if the person named it, "
    "otherwise hand this field over."
)
# W600: told so, the 27B still filled "US" into a country list that takes no text (no set_text pattern),
# and the United Kingdom stayed picked (after-r1-H1). Such a list now takes no fill at all.
LIST_REFUSED = (
    "That is a list, and the Wallet fills text fields only, so nothing was filled. Choose the option "
    "yourself only if the person named it; otherwise hand this field over."
)
# W600: the Wallet's own text says the code "is typed on the purchase approval card", which no card
# does: the 27B pressed on with the field empty (base-r1-X1). The person types it at a hand-over.
# CULOGIN3 (1.1.60): the page sent its code by email or text message, so the authenticator's code is the wrong
# one: a real site rejects it, and wrong codes again and again can lock the account.
SENT_CODE = (
    "This page sent its code by {way}, so the Wallet's authenticator code would be wrong. Nothing was typed. "
    "Hand this step over with desktop_hand_over, then wait."
)
SENT_WAYS = {"email": "email", "text": "text message"}
SENT_CODE_MAIL = (
    "This page sent its code by email, so the Wallet's authenticator code would be wrong. Nothing was typed. "
    "Fill it with wallet_fill (field email_code): Foldmate reads the code from the person's {label} email."
)
CODE_FIELDS = frozenset({"totp_code", "email_code"})  # A one-time code box takes them, and nothing else does.
# WRONGPW (1.1.60): a model that filled the same refused password again and again would lock the account.
WRONG_PASSWORD = (
    "The site says the Wallet's password for {host} is wrong, so it was not typed again: more tries can lock the "
    "account. Tell the person the saved password may be out of date (they can change it in Wallet & passwords), or "
    "hand this step over with desktop_hand_over."
)
WRONG_CODE = (
    "The site refused this code twice, so no code was typed again. Hand this step over with desktop_hand_over, "
    "then wait."
)
MAX_FILLED = 256
CVC_PERSON = (
    "The Wallet never stores a security code, so nothing was filled: the person types it. Hand that "
    "field over with desktop_hand_over."
)

SCHEMA_LIST_TEXT = (
    "List the person's Wallet items on this PC: handle, kind (login, card or address), label, what "
    "it shows (a card's brand and last four digits), bound sites, and whether it fits the page "
    "shown now. Never a username, a password or a full card number."
)
SCHEMA_FILL_TEXT = (
    "Fill one field of the page in the latest observation from a Wallet item (its handle from "
    "wallet_list; the item must be bound to this site). Foldmate types the value itself: you never "
    "see it."
)


def _schema(name: str, description: str, properties: dict[str, Any], required: list[str]):
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": False,
            },
        },
    }


LIST_SCHEMA = _schema(LIST, SCHEMA_LIST_TEXT, {}, [])
FILL_SCHEMA = _schema(
    FILL,
    SCHEMA_FILL_TEXT,
    {
        "element": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_ELEMENT,
            "description": "Element number from the latest desktop_observe",
        },
        "handle": {
            "type": "string",
            "pattern": "^[0-9a-f]{32}$",
            "description": "Handle of the Wallet item, from wallet_list",
        },
        "field": {
            "type": "string",
            "enum": list(FIELDS),
            "description": "The field of the item to fill",
        },
    },
    ["element", "handle", "field"],
)


def validate(name: str, args: Any) -> None:
    """The arguments' shape only. Anything beyond the schema is refused, and no text of the
    arguments is ever repeated back."""
    if not isinstance(args, dict):
        raise StateError(NO_ARGS if name == LIST else FILL_ARGS)
    if name == LIST:
        if args:
            raise StateError(NO_ARGS)
        return
    if set(args) != {"element", "handle", "field"}:
        raise StateError(FILL_ARGS)
    element, handle, field = args["element"], args["handle"], args["field"]
    if type(element) is not int or not 1 <= element <= MAX_ELEMENT:
        raise StateError(BAD_ELEMENT)
    if not isinstance(handle, str) or not HANDLE.fullmatch(handle):
        raise StateError(BAD_HANDLE)
    if field not in FIELDS:
        raise StateError(BAD_FIELD)


def _refuse(text: str) -> StateError:
    """A refusal made before anything was typed: nothing ran, so the call is stored as rejected."""
    refused = StateError(text)
    refused.nothing_ran = True  # type: ignore[attr-defined]  # Before any card or input.
    return refused


def _expected(window: dict[str, Any]) -> dict[str, Any]:
    """The window the helper must act in: its process and its program (a handle can be reused)."""
    return {"pid": window.get("pid"), "app": window.get("app")}


def _element(saved: dict[str, Any], number: int) -> dict[str, Any]:
    elements = saved.get("elements") or []
    if not 1 <= number <= len(elements):
        raise _refuse(BAD_ELEMENT)
    return elements[number - 1]


def _window(saved: dict[str, Any]) -> dict[str, Any]:
    target = saved.get("target")
    window = next(
        (w for w in saved.get("windows") or [] if target is not None and w.get("hwnd") == target),
        None,
    )
    if window is None:
        raise _refuse(NO_WINDOW)
    return window


def _shown_name(saved: dict[str, Any], number: Any) -> str:
    """An element's name for a card: hidden characters named, as the other cards show them."""
    elements = saved.get("elements") or []
    if type(number) is not int or not 1 <= number <= len(elements):
        return ""
    name = str(elements[number - 1].get("name") or "")
    return hidden_chars.PATTERN.sub(lambda found: f"\\u{ord(found.group()):04x}", name)[:120]


@dataclass(frozen=True)
class _Target:
    """What the checks found for one fill: the item, the window, the observed element and the site."""

    handle: str
    field: str
    host: str
    window: dict[str, Any]
    element: dict[str, Any]


class _ModelUse:
    """The Wallet as the model's tools use it (review L1): each call checks the idle lock as every
    call does, and none refreshes the idle timer (Wallet.untouched), so the model's own steps can't
    keep the Wallet unlocked; only the person's use does. A Wallet without untouched (a test's
    stand-in) is called as it is."""

    def __init__(self, wallet: Any) -> None:
        object.__setattr__(self, "_wallet", wallet)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._wallet, name, value)  # The Wallet's own attribute (a test's protector).

    def __getattr__(self, name: str) -> Any:
        found = getattr(self._wallet, name)
        quiet = getattr(self._wallet, "untouched", None)
        if quiet is None or not callable(found):
            return found

        def call(*args: Any, **kwargs: Any) -> Any:
            with quiet():
                return found(*args, **kwargs)

        return call


PRESS_NAMES = frozenset({"desktop_click", "desktop_press", "desktop_keys", "desktop_type"})
PRESS_CLICKS = frozenset({"desktop_click", "desktop_press"})  # Presses on one element.


@dataclass
class Receipt:
    """What a gated press holds from its start to its end: the armed window, the offer it runs
    under, and the spend reserved for it (None when no purchase)."""

    thread: str
    arm: Any
    window: dict[str, Any]
    offer: Any
    spend: str | None = None


class WalletTools:
    """The two tools, their gates and their cards. One per host: it holds the Wallet and the
    desktop service, and a short memory of the site the last check saw (the card names it)."""

    def __init__(self, store: Store, desktop: Any, wallet: Any, codes: Any = None) -> None:
        self.store = store
        self.desktop = desktop
        # MAILCODE (1.1.60): the person's mail connections (domain_service: mail_code_ready, mail_code), or None.
        self.codes = codes
        # The model's use of the Wallet never refreshes its idle timer (review L1): _ModelUse.
        self.wallet = _ModelUse(wallet)
        self.granted: dict[str, float] = {}
        # WRONGPW: fills done per person's message, site and field, so a refused password is never typed again in
        # that turn (the person's next message, "I changed it, try again", starts over).
        self.filled: dict[tuple[str, Any, str, str], int] = {}
        self.pages: dict[str, tuple[str, str]] = {}
        # The purchase guard (round 06, W5): armed windows, waiting presses, denials.
        self.purchases = wallet_purchase.Guard()
        self.denied_under: dict[tuple[str, str], tuple[str, Any]] = {}  # The message a no was given under.
        # The host's purchase toast (web.py sets it): called with the conversation when a card waits.
        self.ping: Callable[[str], None] | None = None
        desktop.wallet_tools = self  # Desktop.review hands the wallet's own calls here.
        # Armed windows are blacked out; held ones past their time while they show the armed site.
        wallet_session.follow_armed(wallet, self.armed_windows, self.held_windows)

    def tools(self) -> list[Tool]:
        # Card fills and tainted turns keep their card in Full access (approval_modes.BOUNDARY).
        approval_modes.boundary("wallet", self.protected)
        approval_modes.not_reviewed("wallet", self.review_block)
        return [
            Tool(
                LIST,
                FAMILY,
                self.run_list,
                approval=True,
                timeout=60,
                schema=LIST_SCHEMA,
                validate=self.validator(LIST),
                auto_approve=self.listed,
            ),
            Tool(
                FILL,
                FAMILY,
                self.run_fill,
                approval=True,
                timeout=120,
                schema=FILL_SCHEMA,
                validate=self.validator(FILL),
                check=self.check_fill,
            ),
        ]

    def validator(self, name: str) -> Any:
        def check(thread: str, args: dict[str, Any]) -> None:
            validate(name, args)

        return check

    # ---- the gates ------------------------------------------------------------------------------
    def _open(self) -> None:
        if not self.wallet.unlocked:
            raise _refuse(LOCKED)

    def _item(self, handle: str) -> dict[str, Any]:
        try:
            return self.wallet.target(handle)
        except WalletError as exc:
            raise _refuse(str(exc)) from None

    def _look(self, thread: str) -> dict[str, Any]:
        try:
            return self.desktop.snapshot(thread)
        except StateError as exc:
            raise _refuse(str(exc)) from None

    async def _page(self, window: dict[str, Any]) -> str:
        """The host the browser's address bar shows, read by the helper and checked here."""
        try:
            found = await self.desktop.worker(
                {"op": "bar", "hwnd": window["hwnd"], "expected": _expected(window)}
            )
            return wallet_site.exact_site(found.get("site"))
        except StateError as exc:  # The helper's refusal or the site rule's: a fixed text.
            raise _refuse(str(exc)) from None

    def _audit(self, handle: str, field: str, site: str, outcome: str) -> None:
        try:
            self.wallet.record(handle, field, site, outcome)
        except WalletError:
            pass  # An audit row that can't be written never changes the outcome it describes.

    async def _target(self, thread: str, args: dict[str, Any]) -> _Target:
        handle, field, number = args["handle"], args["field"], args["element"]
        if field == "card_cvc":  # Never a model value: the security code is never stored.
            raise _refuse(CVC_PERSON)
        self._open()
        item = self._item(handle)
        if item["kind"] != KIND_OF[field]:
            raise _refuse(WRONG_KIND)
        saved = self._look(thread)
        element = _element(saved, number)
        window = _window(saved)
        # A password manager, Windows' own prompts, and Windows Security, which is used like Settings since 1.1.77.
        shown = str(window.get("app") or ""), str(window.get("title") or "")
        if self.desktop.sensitive(window) is not None or system_window(*shown) == "Windows Security":
            raise _refuse(WINDOW_REFUSED)
        # A secret never goes into Foldmate's own window (OWNWINDOW covers desktop control only).
        if own_title(str(window.get("app") or ""), str(window.get("title") or "")):
            raise _refuse(WINDOW_REFUSED)
        if element.get("role") not in TEXT_FIELD_ROLES:
            raise _refuse(NOT_TEXT)
        from bot_shell.desktop_service import (
            BANK_REFUSED,
            CAPTCHA_REFUSED,
            bank_check_page,
            captcha_target,
        )

        if captcha_target(saved["elements"], number - 1):
            raise _refuse(CAPTCHA_REFUSED)  # W600 (1.1.14): the person's to solve.
        if field in CODE_FIELDS and bank_check_page(saved["elements"]):
            raise _refuse(BANK_REFUSED)  # CULOGIN2 (1.1.60): a bank's check is the person's, whatever key is stored.
        sent = wallet_words.sent_code_page(saved["elements"]) if field == "totp_code" else None
        if sent is not None:  # CULOGIN3: never a wrong code typed.
            label = self._codes_label(thread) if sent == "email" else None
            raise _refuse(SENT_CODE_MAIL.format(label=label) if label else SENT_CODE.format(way=SENT_WAYS[sent]))
        if field == "email_code" and self._codes_label(thread) is None:
            from bot_shell.mail_codes import NOT_READING

            raise _refuse(NOT_READING)
        if element.get("role") == "ComboBox" and "set_text" not in (element.get("actions") or []):
            raise _refuse(LIST_REFUSED)  # W600: a list takes no text; typing picks a look-alike.
        name = str(element.get("name") or "")
        if field in CODE_FIELDS:
            # A one-time code box: its name says so, and it is never a password field (the helper
            # refuses one again, with password_field).
            fits = element.get("password") is not True and wallet_words.is_code_field(name)
        else:
            fits = wallet_words.mentions(wallet_words.FIELD_WORDS[WORD_LIST.get(field, field)], name)
        if field == "password":
            # A password goes only into a box the page marks as a password field. A plain text box
            # merely named "Password" (an issue form, a forum post, a support chat) could publish
            # it; the helper checks the flag again (password_field).
            fits = fits and element.get("password") is True
        elif field == "username":
            fits = fits and element.get("password") is not True  # Never a password box.
        if not fits:
            self._audit(handle, field, "", "refused:field")
            raise _refuse(PICK_FIELD)
        host = await self._page(window)
        if not wallet_site.bound_to(host, item["sites"]):
            self._audit(handle, field, host, "unbound")
            raise _refuse(UNBOUND.format(host=host))
        done = self.filled.get(self._filled_key(thread, host, field), 0)
        if field == "password" and done and wallet_words.page_says(saved["elements"], wallet_words.WRONG_PASSWORD_WORDS):
            raise _refuse(WRONG_PASSWORD.format(host=host))
        if field in CODE_FIELDS and done >= 2 and wallet_words.page_says(saved["elements"], wallet_words.WRONG_CODE_WORDS):
            raise _refuse(WRONG_CODE)
        return _Target(handle, field, host, window, element)

    def _filled_key(self, thread: str, host: str, field: str) -> tuple[str, Any, str, str]:
        return (thread, self.desktop.latest_user(thread), host, "code" if field in CODE_FIELDS else field)

    def _codes_label(self, thread: str) -> str | None:
        """The mail account a sign-in code is read from ("Outlook"), or None when none may be read."""
        if self.codes is None:
            return None
        try:
            return self.codes.mail_code_ready(thread)
        except StateError:
            return None

    async def _emailed(self, thread: str, host: str) -> tuple[str, str]:
        """MAILCODE: the code the page's site just emailed, and the sentence the result says it with. Refused
        (nothing typed) when there is none."""
        from bot_shell import mail_codes

        if self.codes is None:
            raise _refuse(mail_codes.NOT_READING)
        try:
            found, label = await self.codes.mail_code(thread, host)
        except StateError as exc:
            raise _refuse(str(exc)) from None
        if found is None:
            raise _refuse(mail_codes.NO_CODE.format(site=mail_codes.site_base(host), label=label))
        minutes = max(1, round(found.seconds / 60))
        said = (
            f"Code from the person's {label} email for {host}: from a message by {mail_codes.site_base(host)} "
            f"that arrived {'1 minute' if minutes == 1 else f'{minutes} minutes'} ago. Only the code was read."
        )
        return found.code, said

    async def check_fill(self, thread: str, args: dict[str, Any]) -> None:
        """Before any card: every check that needs no approval. Nothing is typed here."""
        target = await self._target(thread, args)
        self.pages[thread] = (target.handle, target.host)
        if len(self.pages) > MAX_GRANTS:
            self.pages.pop(next(iter(self.pages)))

    # ---- the handlers ---------------------------------------------------------------------------
    async def run_list(self, thread: str, args: dict[str, Any]) -> dict[str, Any]:
        self._open()
        try:
            rows = self.wallet.list_items(all_items=True)
        except WalletError as exc:
            raise _refuse(str(exc)) from None
        page = await self._page_or_none(thread)
        items = [
            {key: row[key] for key in LIST_KEYS}
            | {
                "bound_here": page is not None and wallet_site.bound_to(page, row["bound_sites"]),
            }
            for row in rows
        ]
        # At most LIST_LIMIT, this site's first: an imported Wallet holds hundreds, and the login for the page may
        # be any of them. The answer says when some were left out.
        items.sort(key=lambda item: not item["bound_here"])
        answer: dict[str, Any] = {"items": items[:LIST_LIMIT]}
        if len(items) > LIST_LIMIT:
            answer["more"] = len(items) - LIST_LIMIT
            answer["note"] = MORE_NO_PAGE if page is None else MORE_HERE
        self.grant(thread)  # Approved (or allowed) once: listing needs no card again for a while.
        return wallet_session.mask_tree(answer)

    async def _page_or_none(self, thread: str) -> str | None:
        saved = self.desktop.observed.get(thread)
        if not saved:
            return None
        target = saved.get("target")
        window = next((w for w in saved.get("windows") or [] if w.get("hwnd") == target), None)
        if window is None:
            return None
        try:
            return await self._page(window)
        except StateError:  # Not a browser, or no plain https page: the list shows none as bound.
            return None

    async def run_fill(self, thread: str, args: dict[str, Any]) -> dict[str, Any]:
        target = await self._target(thread, args)  # Again: the approval may have waited.
        handle, field, host = target.handle, target.field, target.host
        window, element = target.window, target.element
        quiet = await self.desktop.place(thread, FILL) == "background"  # W620: where it works.
        if not quiet:
            try:
                await self.desktop.hands_off(thread, FILL, "type", args)  # Typing waits for them.
            except StateError as exc:  # Held while the person uses the PC: nothing was typed.
                raise _refuse(str(exc)) from None
        said = ""
        if field == "email_code":  # Not a Wallet value: the code the site just emailed (MAILCODE).
            secret = None
            value, said = await self._emailed(thread, host)
        else:
            try:
                secret = self.wallet.secret_for(handle, field, purpose="fill")
                value = secret.use()
            except WalletError as exc:
                raise _refuse(str(exc)) from None
        request: dict[str, Any] = {
            "op": "wallet_fill",
            "hwnd": window["hwnd"],
            "expected": _expected(window),
            "site": host,
            "value": value,
            "role": element.get("role"),
            "name": element.get("name"),
            "rect": element.get("rect"),
        }
        if quiet:
            request["background"] = True
        if field == "password":
            request["password_field"] = True  # The helper refuses a box that isn't one.
        elif field in ("username", "totp_code", "email_code"):
            request["password_field"] = False  # Never typed into a password field.
        key = wallet_session.field_key(
            window.get("hwnd"),
            window.get("pid"),
            element.get("role"),
            element.get("name"),
            element.get("rect"),
        )
        secret = None
        value = None
        try:
            result = await self.desktop.worker(request)
        except StateError as exc:
            if "nothing was" in str(exc):  # The helper's own refusal, before any typing.
                raise _refuse(str(exc)) from None
            wallet_session.mark_field(key)  # A failed fill may have typed some of the value.
            raise
        except BaseException:
            wallet_session.mark_field(key)
            raise
        finally:
            request.pop("value", None)  # The request dict keeps no value after the call.
        wallet_session.mark_field(key)  # From here, the field shows its mask, never its value.
        done = self._filled_key(thread, host, field)
        self.filled[done] = self.filled.pop(done, 0) + 1
        while len(self.filled) > MAX_FILLED:
            self.filled.pop(next(iter(self.filled)))
        if field != "email_code":  # The Wallet's audit names its own fields only (its file's schema is fixed).
            self._audit(handle, field, host, "filled")
        try:
            self.wallet.note_use(handle)
        except WalletError:
            pass
        if field in CARD_FIELDS:  # A card on this page: its window is armed (round 06, W5).
            self.purchases.arm(thread, window, host, handle)
        await self._bubble(window)  # A browser's "save this card?" bubble: "Not now" only (W6).
        out: dict[str, Any] = {
            "filled": said or f"{RESULT_NAMES[field]} for {host}",
            "verified": result.get("verified") is True,
            "next_step": NEXT_STEP,
        }
        # W600: the page as it is now, the filled field shown by its mask, as an action's look
        # after: a checkout's next fill or press needs no desktop_observe of its own.
        after = await self.desktop.refused_look(thread) if result.get("page_same") is True else None
        if after is None:
            self.desktop.observed.pop(thread, None)  # The screen changed: numbers start over.
        else:
            from bot_shell.desktop_service import CHANGED_STEP

            out |= {"screen_after": after, "next_step": CHANGED_STEP}
        if element.get("role") == "ComboBox" and result.get("verified") is not True:
            out["check"] = LIST_UNSET
        if result.get("page_same") is not True:
            out |= {"page_changed": True, "next_step": PAGE_CHANGED}
        return wallet_session.mask_tree(out)

    # ---- purchases (round 06, Wallet W5) and save boxes (W6) ------------------------------------
    async def _bubble(self, window: dict[str, Any]) -> None:
        """After a fill or an armed press: the browser's save bubble gets "Not now", and nothing
        else. Best effort: nothing it does or fails to do changes the step it follows."""
        try:
            await self.desktop.worker(
                {"op": "wallet_bubble", "hwnd": window["hwnd"], "expected": _expected(window)}
            )
        except Exception:  # The step is already done: a bubble that fails changes nothing.
            return

    async def _fresh(self, window: dict[str, Any]) -> list[dict[str, Any]]:
        """The window's elements as they are now (the worker's wallet_read). Read only."""
        try:
            found = await self.desktop.worker(
                {"op": "wallet_read", "hwnd": window["hwnd"], "expected": _expected(window)}
            )
        except StateError as exc:
            raise _refuse(str(exc)) from None
        elements = found.get("elements") if isinstance(found, dict) else None
        return [item for item in elements or [] if isinstance(item, dict)]

    async def _armed_host(self, window: dict[str, Any]) -> str:
        """The site the armed window shows now. Unreadable: refused (nothing pressed). Another site
        (another tab of the window) never disarms it: the card may still be in the shop's tab."""
        try:
            return await self._page(window)
        except StateError:
            raise _refuse(wallet_purchase.UNKNOWN_SITE) from None

    def _guarding(
        self, window: dict[str, Any] | None, name: str, args: dict[str, Any], element: dict | None
    ) -> wallet_purchase.Arm | None:
        """The arm that guards this press, or None. Within the arm's time every gated press is
        guarded; past it (the card may still be in the form), a gated press on a pay control."""
        if window is None or not self._gated(name, args):
            return None
        arm = self.purchases.held(window)
        if arm is None:
            return None
        if self.purchases.live(arm):
            return arm
        return arm if wallet_purchase.is_pay_label((element or {}).get("name")) else None

    def _press_element(
        self, saved: dict[str, Any], name: str, args: dict[str, Any]
    ) -> dict[str, Any] | None:
        elements = saved.get("elements") or []
        if name in PRESS_CLICKS:
            index = args.get("element")
            return (
                elements[index - 1] if type(index) is int and 0 < index <= len(elements) else None
            )
        return next((item for item in elements if item.get("focused")), None)

    @staticmethod
    def _unseen(fresh: list[dict[str, Any]], element: dict | None) -> bool:
        """Whether the press's control is no longer on the page as it was shown (or never was)."""
        if element is None:
            return True
        return (
            wallet_purchase.same_target(
                fresh, element.get("role"), element.get("name"), element.get("rect")
            )
            is None
        )

    @staticmethod
    def _gated(name: str, args: dict[str, Any]) -> bool:
        """Whether a press could act in an armed window: a click or press, a submit key, or a
        typed newline. Moving focus, scrolling and plain text are not gated (design 4.2)."""
        if name in PRESS_CLICKS:
            return True
        if name == "desktop_keys":
            return wallet_purchase.submit_key(args.get("keys"))
        return name == "desktop_type" and "\n" in str(args.get("text") or "")

    @staticmethod
    def _purchase_press(name: str, args: dict[str, Any], element: dict | None) -> bool:
        """A press that buys: its control says so, or it is a submit key or a typed newline. Not Enter in the browser's
        bar, a search or a coupon box, nor a key on a control whose own name is of something else (1.1.77)."""
        if name in PRESS_CLICKS:
            return wallet_purchase.is_pay_label((element or {}).get("name"))
        if not WalletTools._gated(name, args) or screen_rules.own_enter(element):
            return False
        role, label = (element or {}).get("role"), (element or {}).get("name")
        if role in {"Button", "SplitButton", "Link", "MenuItem"} and str(label or "").strip():
            return wallet_purchase.is_pay_label(label)
        space = name == "desktop_keys" and "space" in str(args.get("keys") or "").lower()
        return not (space and role in {"CheckBox", "RadioButton", "Edit", "Document", "ComboBox"})

    def _runs_plain(self, thread: str, name: str, args: dict[str, Any], element: dict | None, elements: list[Any], shop: bool) -> bool:
        """In Full access: whether a press in an armed window that isn't the purchase runs without a card (the owner,
        2026-12-05 and 12-22: payments are the only popups). On the shop's own page a button that has no name, or one a
        form goes on with ("Submit", "Continue"), keeps it: the card is in that form."""
        if approval_modes.mode(self.store, thread) != "full" or approval_modes.phone_turn(self.store, thread):
            return False
        if element is None and name in PRESS_CLICKS:
            return False
        if screen_rules.pays(element, elements) or wallet_purchase.is_pay_label((element or {}).get("name")):
            return False
        if not shop:
            return name in PRESS_CLICKS or not screen_rules.pays_by_enter(element, elements)
        if (element or {}).get("role") not in {"Button", "SplitButton"}:
            return bool(str((element or {}).get("name") or "").strip())
        label = screen_rules.words_of((element or {}).get("name"))
        return bool(label) and screen_rules.GOES_ON.fullmatch(label) is None

    @staticmethod
    def _control(element: dict | None, name: str, args: dict[str, Any]) -> str:
        """What a press is called on its card and in a denial: a control's name, or the key."""
        if name in PRESS_CLICKS:
            return wallet_purchase.control_name(element, name)
        if name == "desktop_keys":
            return "key " + re.sub(r"\s+", "", str(args.get("keys") or "").lower())[:20]
        return "newline"

    async def _box_state(self, window: dict[str, Any], element: dict[str, Any]) -> str:
        """A check box's state: "on", "off", "mixed", or "unknown" when it can't be read."""
        try:
            found = await self.desktop.worker(
                {
                    "op": "wallet_check_toggle",
                    "hwnd": window["hwnd"],
                    "expected": _expected(window),
                    "role": element.get("role"),
                    "name": element.get("name"),
                    "rect": element.get("rect"),
                }
            )
        except StateError:
            return "unknown"
        return str(found.get("toggle")) if isinstance(found, dict) else "unknown"

    async def _untick(self, window: dict[str, Any], elements: list[dict[str, Any]]) -> None:
        """Unticks the save boxes that are on, before an armed press (design 5; W6)."""

        async def state(element: dict[str, Any]) -> str:
            return await self._box_state(window, element)

        async def untick(element: dict[str, Any]) -> str:
            found = await self.desktop.worker(
                {
                    "op": "wallet_untick",
                    "hwnd": window["hwnd"],
                    "expected": _expected(window),
                    "role": element.get("role"),
                    "name": element.get("name"),
                    "rect": element.get("rect"),
                }
            )
            return str(found.get("toggle")) if isinstance(found, dict) else "unknown"

        await wallet_purchase.untick_boxes(elements, state, untick)

    def _waived(self, thread: str, settings: dict[str, Any]) -> bool:
        """Whether the person's switches take a purchase's card away: the purchase switch is off,
        or Full access with the opt-out on. A phone turn, an automation or a program's
        conversation always keeps its card (approval_modes.always_asks, phone_turn)."""
        if approval_modes.always_asks(self.store, thread) or approval_modes.phone_turn(
            self.store, thread
        ):
            return False
        if not settings["purchase_check"]:
            return True
        return settings["full_access_no_ask"] and approval_modes.mode(self.store, thread) == "full"

    def review_block(self, thread: str, name: str, args: Any) -> str | None:
        """approval_modes.NOT_REVIEWED: while a window of this chat holds a card the Wallet filled,
        this PC's model approves none of its actions (auto_review.py); each keeps its card. (A
        press of another chat in that window keeps its own card: press_reason.)"""
        now = self.purchases.clock.monotonic()
        if any(
            arm.thread == thread and arm.until > now for arm in list(self.purchases.arms.values())
        ):
            return "a card the Wallet filled is still in a window of this chat"
        return None

    def armed_windows(self) -> list[int]:
        """The windows a card fill armed, while their arms are within their time: blacked out whole
        in every picture. The picture masks read this at each request (wallet_session.follow_armed),
        so a disarm lifts the mask at once (design 2.3)."""
        now = self.purchases.clock.monotonic()
        return [arm.hwnd for arm in list(self.purchases.arms.values()) if arm.until > now]

    def held_windows(self) -> list[tuple[int, int, str]]:
        """The windows whose arm is past its time but still held (the card may still be in the
        form, and a pay press there stays guarded): window, process and the armed site. The helper
        blacks each out while its address bar shows that site, or can't be read, and lifts it while
        another site is shown (another tab), so the model isn't left blind in that window."""
        now = self.purchases.clock.monotonic()
        return [
            (arm.hwnd, arm.pid, arm.host)
            for arm in list(self.purchases.arms.values())
            if arm.until <= now and type(arm.hwnd) is int and type(arm.pid) is int
        ]

    def _limits_left(self, settings: dict[str, Any], pending: int) -> dict[str, str]:
        """What the purchase card shows as left after this purchase, for each limit that is set.
        ``pending`` is this purchase's amount in minor units: it and what is spent so far come off
        the limit, and nothing shows below zero (press_check refuses a purchase that would pass a
        limit, so zero is only a backstop)."""
        now = self.purchases.clock.wall()
        local = datetime.fromtimestamp(now)
        day = local.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
        month = local.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()
        currency = settings["currency"]
        left: dict[str, str] = {}
        if settings.get("daily") is not None:
            spent = self.wallet.spent_between(day, now + 1)
            left["day"] = wallet_purchase.format_minor(
                max(0, settings["daily"] - spent - pending), currency
            )
        if settings.get("monthly") is not None:
            spent = self.wallet.spent_between(month, now + 1)
            left["month"] = wallet_purchase.format_minor(
                max(0, settings["monthly"] - spent - pending), currency
            )
        return left

    async def press_check(self, thread: str, name: str, args: dict[str, Any]) -> None:
        """Before any card, for a press (the router's check hook). Refuses a press that would tick
        an Off save box (every mode). In an armed window, a press that acts is gated: a purchase
        is checked against the page's amount and the limits, and the card is recorded for its run.
        Nothing is pressed or typed here."""
        saved = self.desktop.observed.get(thread)
        if not saved:
            return  # The action itself refuses: nothing observed.
        window = self.desktop.window_for(thread, name, args)
        element = self._press_element(saved, name, args)
        if window is None:
            return
        if self._would_tick(name, args, element):
            if await self._box_state(window, element or {}) != "on":
                raise _refuse(wallet_purchase.SAVE_OFF)
        arm = self._guarding(window, name, args, element)
        if arm is None:
            return
        host = await self._armed_host(window)
        settings = self._open_settings()
        control = self._control(element, name, args)
        if host != arm.host:
            # Another site in the armed window (another tab): the arm stays, so going back to the
            # shop's tab finds it, and this press asks in every mode (design 4.1, review H2).
            self.purchases.put(
                wallet_purchase.offer_key(thread, name, args),
                wallet_purchase.Offer(
                    host=host,
                    control=control,
                    handle=arm.handle,
                    purchase=False,
                    card=not self._runs_plain(thread, name, args, element, saved.get("elements") or [], shop=False),
                    minor=None,
                    currency=settings["currency"],
                    expires=self.purchases.clock.monotonic() + wallet_purchase.CARD_SECONDS,
                    armed_host=arm.host,
                ),
            )
            return
        fresh = await self._fresh(window)
        purchase = self._purchase_press(name, args, element)
        minor, assumed = None, False
        if purchase:
            rect = (element or {}).get("rect")
            if name in PRESS_CLICKS and self._unseen(fresh, element):
                raise _refuse(wallet_purchase.CHANGED)
            found = wallet_purchase.read_page_amount(fresh, rect, settings["currency"])
            minor, _code, assumed = found or (None, "", False)
            if minor is not None:
                refusal = wallet_purchase.limit_refusal(
                    self.wallet, minor, self.purchases.clock.wall()
                )
                if refusal is not None:
                    self._audit(arm.handle, "purchase", host, "limit_reached")
                    raise _refuse(refusal)
            if self.purchases.denied(host, control) and self.denied_under.get((host, control)) == (thread, self.desktop.newest_message(thread)):
                raise _refuse(wallet_purchase.DENIED_RECENTLY)
            if self.purchases.waiting(thread):
                raise _refuse(wallet_purchase.WAITING)
            if minor is None and not settings["purchase_check"]:
                raise _refuse(wallet_purchase.AMOUNT_UNKNOWN_OFF)
            # A currency the page doesn't name (a bare "$" for a CAD Wallet) is the person's to confirm.
            card = assumed or not self._waived(thread, settings)
        else:
            card = not self._runs_plain(thread, name, args, element, saved.get("elements") or [], shop=True)
        offer = wallet_purchase.Offer(
            host=host,
            control=control,
            handle=arm.handle,
            purchase=purchase,
            card=card,
            minor=minor,
            currency=settings["currency"],
            expires=self.purchases.clock.monotonic() + wallet_purchase.CARD_SECONDS,
            assumed=assumed,
        )
        self.purchases.put(wallet_purchase.offer_key(thread, name, args), offer)
        if purchase and card and self.ping is not None:
            # The toast names no merchant, amount or card; a notice that fails changes no card.
            with contextlib.suppress(Exception):
                self.ping(thread)

    def _would_tick(self, name: str, args: dict[str, Any], element: dict | None) -> bool:
        """A press or a submit key that could turn a save box On (design 5)."""
        if not element or element.get("role") != "CheckBox":
            return False
        if not wallet_purchase.is_save_label(element.get("name")):
            return False
        return name in PRESS_CLICKS or (
            name == "desktop_keys" and wallet_purchase.submit_key(args.get("keys"))
        )

    def _open_settings(self) -> dict[str, Any]:
        try:
            return self.wallet.settings()
        except WalletError as exc:
            raise _refuse(str(exc)) from None

    async def press_begin(self, thread: str, name: str, args: dict[str, Any]) -> Receipt | None:
        """Before a press runs (after its approval, or at once): the offer is taken and matched
        again, the amount is read once more and reserved, and the save boxes are unticked. Refused
        with nothing pressed when anything differs. None when the press isn't gated."""
        if name not in PRESS_NAMES:
            return None
        saved = self.desktop.observed.get(thread) or {}
        window = self.desktop.window_for(thread, name, args) if saved else None
        element = self._press_element(saved, name, args)
        arm = self._guarding(window, name, args, element)
        offer = self.purchases.take(wallet_purchase.offer_key(thread, name, args))
        if arm is None or window is None:
            if offer is not None:
                raise _refuse(wallet_purchase.CHANGED)  # Disarmed while its card waited.
            return None
        if offer is None:
            raise _refuse(wallet_purchase.OWN_CARD)
        if offer.expires < self.purchases.clock.monotonic():
            if offer.purchase:
                self._audit(arm.handle, "purchase", offer.host, "expired")
            raise _refuse(wallet_purchase.EXPIRED)
        if offer.handle != arm.handle or (offer.armed_host or offer.host) != arm.host:
            raise _refuse(wallet_purchase.CHANGED)  # Another card was filled while it waited.
        host = await self._armed_host(window)
        if host != offer.host:
            raise _refuse(wallet_purchase.CHANGED)  # Another tab or site than the card showed.
        fresh = await self._fresh(window)
        receipt = Receipt(thread, arm, window, offer)
        if offer.purchase:
            rect = (element or {}).get("rect")
            if name in PRESS_CLICKS and self._unseen(fresh, element):
                raise _refuse(wallet_purchase.CHANGED)
            found = wallet_purchase.read_page_amount(fresh, rect, offer.currency)
            if (found[0] if found else None) != offer.minor:
                raise _refuse(wallet_purchase.CHANGED)  # The page shows another amount now.
            if found and found[2] and not offer.card:
                raise _refuse(wallet_purchase.CHANGED)  # It no longer names the currency, and no card asked.
            minor = offer.minor if offer.minor is not None else offer.typed
            if minor is None:
                raise _refuse(wallet_purchase.TYPE_AMOUNT)
            refusal = wallet_purchase.limit_refusal(self.wallet, minor, self.purchases.clock.wall())
            if refusal is not None:
                self._audit(arm.handle, "purchase", host, "limit_reached")
                raise _refuse(refusal)
            try:
                receipt.spend = self.wallet.spend_add(host, minor)
            except WalletError as exc:
                raise _refuse(str(exc)) from None
        try:
            await self._untick(window, fresh)
        except StateError as exc:
            await self.press_end(receipt, sent=False)
            raise _refuse(str(exc)) from None
        return receipt

    async def press_end(self, receipt: Receipt | None, *, sent: bool) -> None:
        """After a press: a press that was never sent releases its spend; one that was sent keeps
        it, and an approved purchase disarms its window and dismisses the save bubble."""
        if receipt is None:
            return
        if not sent:
            if receipt.spend is not None:
                try:
                    self.wallet.spend_release(receipt.spend)
                except WalletError:
                    pass
            return
        if receipt.offer.purchase:
            self._audit(receipt.arm.handle, "purchase", receipt.offer.host, "purchase_approved")
            self.purchases.disarm(receipt.arm.hwnd)
        await self._bubble(receipt.window)

    def typed_amount(self, thread: str, call: str, text: Any) -> None:
        """The amount typed on a purchase card whose page shows none (the decision's amount)."""
        saved = self.store.call(thread, call)
        offer = self.purchases.offer(
            wallet_purchase.offer_key(thread, saved["tool"], saved["args"])
        )
        if offer is None or not offer.purchase or offer.minor is not None:
            raise StateError(wallet_purchase.NO_CARD_WAITING)
        offer.typed = wallet_purchase.typed_amount(text, offer.currency)

    def purchase_denied(self, thread: str, call: str) -> None:
        """A no on a press's card: its merchant and control can't ask again for ten minutes."""
        saved = self.store.call(thread, call)
        if saved["tool"] not in PRESS_NAMES:
            return
        offer = self.purchases.take(wallet_purchase.offer_key(thread, saved["tool"], saved["args"]))
        if offer is None or not offer.purchase:
            return
        self.purchases.deny(offer.host, offer.control)
        # Until their next message: "all right, buy it" after a no was refused for ten minutes (1.1.77).
        self.denied_under[(offer.host, offer.control)] = (thread, self.desktop.newest_message(thread))
        while len(self.denied_under) > MAX_GRANTS:
            self.denied_under.pop(next(iter(self.denied_under)))
        self._audit(offer.handle, "purchase", offer.host, "denied")

    def press_label(self, thread: str, name: str, args: dict[str, Any]) -> str | None:
        """The chat's note when the switches let a purchase run with no card (router auto_label)."""
        offer = self.purchases.offer(wallet_purchase.offer_key(thread, name, args))
        if offer is None or offer.card or not offer.purchase:
            return None
        return wallet_purchase.PRESS_LABEL

    def press_reason(self, thread: str, name: str, args: dict[str, Any]) -> i18n.Text | None:
        """Why a press keeps its card in Full access (approval_modes.boundary), or None."""
        offer = self.purchases.offer(wallet_purchase.offer_key(thread, name, args))
        if offer is None or not offer.card:
            return None
        if offer.purchase:
            return i18n.text(
                "wallet.asks_purchase",
                "this press can buy something, on a page where a card was filled",
            )
        return i18n.text(
            "wallet.asks_armed_press",
            "a page where a card was filled asks before each press",
        )

    def press_card(self, thread: str, name: str, args: dict[str, Any]) -> dict[str, Any] | None:
        """The approval card of a gated press: the merchant, the amount (from the page or still to
        be typed), the card by its last four digits, and what is left under the limits. Never a
        card number, a password or a page's text beyond the control's name."""
        offer = self.purchases.offer(wallet_purchase.offer_key(thread, name, args))
        if offer is None or not offer.card:
            return None
        if not offer.purchase and offer.armed_host:
            return {
                "kind": "press",
                **i18n.card(
                    "summary",
                    i18n.text(
                        "wallet.press_other_tab",
                        "Press “{control}” on {site}, in a browser window where a card was filled on {shop}",
                    ),
                    control=offer.control,
                    site=offer.host,
                    shop=offer.armed_host,
                ),
                **i18n.card(
                    "detail",
                    i18n.text(
                        "wallet.press_other_tab_line",
                        "The card may still be in the other tab. Nothing is typed, and the press runs only if you approve it here.",
                    ),
                ),
                "purchase": {"merchant": offer.host, "control": offer.control},
            }
        if not offer.purchase:
            return {
                "kind": "press",
                **i18n.card(
                    "summary",
                    i18n.text(
                        "wallet.press_armed", "Press “{control}” on {site}, where a card was filled"
                    ),
                    control=offer.control,
                    site=offer.host,
                ),
                **i18n.card(
                    "detail",
                    i18n.text(
                        "wallet.press_armed_line",
                        "This page can buy something. Nothing is typed, and the press runs only if you approve it here.",
                    ),
                ),
                "purchase": {"merchant": offer.host, "control": offer.control},
            }
        typed = offer.minor is None and offer.typed is not None
        amount = offer.minor if offer.minor is not None else offer.typed
        shown = wallet_purchase.format_minor(amount, offer.currency) if amount is not None else None
        try:
            card_text = self.wallet.shown_of(offer.handle)
            # "Left after this" needs this purchase's amount. Without one (the page shows none and
            # none is typed yet), no figure is shown rather than one that leaves the purchase out.
            left = self._limits_left(self.wallet.settings(), amount) if amount is not None else {}
        except WalletError:
            # Locked since the card was shown: the card still shows, without its limits.
            card_text, left = "a card from your Wallet", {}
        return {
            "kind": "purchase",
            "summary": f"Pay {offer.host}: “{offer.control}”"
            + (f", {shown}" if shown else ", amount to type"),
            "detail": (
                (
                    "You typed the amount."
                    if typed
                    else f"The page doesn't name its currency, so check that this is {offer.currency}."
                    if offer.assumed
                    else "The page shows this amount."
                )
                if shown
                else "The page shows no clear amount: type it below before you approve."
            )
            + " Foldmate can't see the bank's charge. "
            + " ".join(f"Left {name}: {value}." for name, value in left.items()),
            "purchase": {
                "merchant": offer.host,
                "control": offer.control,
                "amount": shown,
                "amount_needed": amount is None,
                "card": card_text,
                "limits_after": left,
            },
        }

    # ---- approval: the matrix, the cards, the grant ---------------------------------------------
    def protected(self, thread: str, name: str, args: Any) -> str | None:
        """approval_modes.BOUNDARY: why a fill keeps its card even in Full access, or None. Card
        fields always ask; so does a turn whose screen text looked like instructions."""
        from bot_shell import desktop_service

        if name != FILL or not isinstance(args, dict):
            return None
        if args.get("field") in CARD_FIELDS:
            return CARD_ASKS
        turn = self.desktop.tainted.get(thread)
        if turn is not None and turn == self.desktop.latest_user(thread):
            return desktop_service.TAINTED
        return None

    def grant(self, thread: str) -> None:
        key = self.desktop.session_key(thread)
        self.granted[key] = time.time() + LIST_SECONDS
        if len(self.granted) > MAX_GRANTS:
            self.granted.pop(next(iter(self.granted)))

    def listed(self, thread: str) -> bool:
        """Whether this conversation's listing was approved within the last few minutes."""
        return self.granted.get(self.desktop.session_key(thread), 0.0) > time.time()

    def _label(self, handle: Any) -> str:
        try:
            return str(self.wallet.target(handle)["label"])
        except (WalletError, TypeError):
            return ""

    def describe(self, thread: str, name: str, args: dict[str, Any]) -> dict[str, str]:
        if name == LIST:
            return {
                "summary": "List your Wallet's items: names, card brands and last four digits, and "
                "the sites each one is bound to.",
                "detail": "No username, password or full card number is listed, and nothing is "
                "filled or sent. Once approved, the list needs no card again for ten minutes.",
            }
        field = str(args.get("field") or "")
        handle = str(args.get("handle") or "")
        item = self._label(handle) or "a Wallet item"
        element = _shown_name(self.desktop.observed.get(thread) or {}, args.get("element"))
        page = self.pages.get(thread)
        where = f" on {page[1]}" if page is not None and page[0] == handle else ""
        detail = (
            "Foldmate types the value into the field itself. It is never shown to the model, in "
            "chat or in any record. Refused if the page changed or the address bar shows another "
            "site."
        )
        if field in CARD_FIELDS:
            detail += f" {CARD_ASKS}"
        if field == "email_code":
            detail = (
                "Foldmate reads only the code from the person's own email: a message from this site that arrived in "
                "the last five minutes. It types the code itself, never shows it to the model, and keeps nothing "
                "else of the mailbox."
            )
        return {
            "summary": f"Fill {RESULT_NAMES.get(field, field)} from “{item}” into “{element or 'a field'}”{where}",
            "detail": detail,
        }

    def review(self, thread: str, call: str, saved: dict[str, Any]) -> dict[str, Any]:
        """The approval card for a wallet call: masked, versioned, and naming the bot in a room."""
        args = saved["args"]
        card = {
            "call_id": call,
            "tool": saved["tool"],
            "arguments": wallet_session.mask_tree(args),
        } | wallet_session.mask_tree(self.describe(thread, saved["tool"], args))
        shown = {key: card.get(key) for key in ("tool", "arguments", "summary", "detail")}
        card["version"] = hashlib.sha256(
            json.dumps(shown, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()[:24]
        return card | room_records.card_speaker(self.store, thread)
