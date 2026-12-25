"""The Wallet's vault core (round 06, phase W1): logins, cards and addresses in one encrypted file.

The model never gets a value from here. It gets handles, masked labels and Secret objects that
only the host can read. There are no tools, no page code and no network in this module.

File layout, wallet.enc in the profile folder (out of backups, see profile_storage.TOP_FILES):
  magic      13 bytes: "PRM-WALLET-1" and a NUL
  mode        1 byte: 0 = Windows account only, 1 = with the master passphrase
  file id    16 bytes: random; binds the body to this file
  kek salt   16 bytes: the scrypt salt (zeros in mode 0); new on every passphrase change
  wrap len    4 bytes: big-endian, at most 4096
  wrapped     n bytes: mode 0: DPAPI(K); mode 1: DPAPI(nonce || AES-256-GCM_KEK(K))
  body        nonce (12) || AES-256-GCM_K(the JSON document)
              AAD = magic || mode || file id, so the body cannot move between files or modes.
              The inner wrap's AAD adds the salt.

K is a random 256-bit key, never stored unwrapped. KEK = scrypt(passphrase, salt, n=2**17, r=8,
p=1): the cost backup_format.py and the cookie vault already use. Changing the passphrase rewraps
K only; the body bytes are not touched.

More ways in (1.2 chunk two), only for a Wallet with a master passphrase, in wallet.slots beside it
(wallet_slots.py; out of backups and deleted with the profile, exactly as wallet.enc is):
- A recovery key: an X25519 key pair whose private key the printable key (shown once, never stored)
  unwraps, and K sealed to its public key, so K can be sealed again whenever it changes. A recovery
  unlock opens the Wallet in a *recovering* state where only reset_passphrase() and lock() work; the
  reset gives the Wallet a new K and a new file id in one write, so the used key, an old copy of
  wallet.slots or an old header put back beside the new file are dead, and Windows Hello is off
  until turned on again. (Putting back the old wallet.enc and wallet.slots together is putting back
  the old Wallet, which opens as it did: no file format can prevent that.)
- K changes (_rotate, one write of wallet.enc, then wallet.slots) when the passphrase is changed or
  removed, Windows Hello is turned off or changes mode, and at the reset above. So an older
  wallet.slots, with whatever once opened it (a Hello signature seen once, say), opens nothing.
- Windows Hello, under this Wallet's own Windows credential (its public key and name are kept in
  wallet.slots, and every signature is checked against that key first), in one of two modes:
  "always" (the owner's default, 2026-11-12): wallet.slots also holds K wrapped under a key derived
  from Hello's signature over a stored challenge, so Hello opens the Wallet at any time, even right
  after Foldmate starts. Honest limit: a program running as the person that gets ONE Hello approval
  for this credential (the person's face, finger or PIN at Windows' prompt) can open the Wallet, and
  a signature it captures keeps opening that same K until K changes; Windows' prompt, the page's
  warning to cancel prompts the person didn't ask for, and the command guard (a check on the words
  of the model's own PC commands, not a wall) stand in its way.
  "session" ("Ask for my passphrase when Foldmate starts"): nothing that Hello alone can open is on
  disk. After the passphrase was typed, an idle lock (the timer only) keeps K in this process's
  memory, protected by Windows for this process only (wallet_memory.py, CryptProtectMemory); Hello's
  signature over a fresh random challenge releases it. The held copy is dropped on Lock now,
  lockdown, a passphrase change or removal, Hello turned off, HELLO_FAILURES failed checks in a row,
  HELLO_HOLD after the passphrase was last typed, and process exit. It protects against a copied
  file and a program that only reads files; not against a program running as the person that
  attacks Foldmate itself (it can call CryptUnprotectMemory inside Foldmate during the hold).
  In both modes, HELLO_FAILURES failed checks in a row pause Hello until the passphrase is typed; the
  count is kept in the entry, so a restart doesn't clear it (the entry itself stays). A Hello unlock
  is not the passphrase: what asks for it typed (making a recovery key, Hello on, off in "always" or
  its mode, the passphrase, the opt-outs) still does, a Hello unlock never resets the passphrase's
  failure count, and only Copy password, Copy code and Show code accept Hello in its place
  (confirm_with_hello). Removing the passphrase removes everything in wallet.slots.

The one policy for the passphrase is here: requires_passphrase() and check_passphrase().
Honest limits: Python cannot wipe every copy. The key bytearray is zeroed on lock, but the cipher
objects, bytes copies, scrypt output, decoded JSON strings and Secret text stay in memory until the
garbage collector frees them, and a same-user process can read memory while the Wallet is open.
"""

from __future__ import annotations

import contextlib
import copy
import hmac
import json
import math
import re
import secrets
import threading
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import idna
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from bot_shell import i18n, wallet_slots, wallet_totp
from bot_shell.secure_store import atomic_write, dpapi
from bot_shell.store import StateError
from bot_shell.wallet_purchase import ZERO_DECIMALS
from bot_shell.wallet_redact import (
    Redactor,
    brand_of,
    card_shown,
    digits,
    luhn_valid,
)

FILE = "wallet.enc"
# A Wallet set aside for a new one (set_aside): its two files, each with the date and time.
SET_ASIDE = re.compile(r"wallet\.(?:enc|slots)\.[0-9]{8}-[0-9]{6}")
MAGIC = b"PRM-WALLET-1\x00"
# Worst case (WALLETTOTP, 2026-10-26, measured by test_wallet_totp_06): 1,000 logins with 8 long sites,
# 256-character emoji passwords, 80-character labels and 64-byte keys, plus 500 audit rows and 2,000
# spend rows, are 3,860,840 bytes (3.7 MiB). The cap is about twice that. Older builds refuse a
# Wallet over 300 items (help: rollback).
MAX_FILE = 8 * 1024 * 1024
MAX_ITEMS = 1000  # Including recently deleted ones.
MAX_WRAPPED = 4096
PASSPHRASE_RANGE = (16, 256)
SCRYPT_N = 2**17
IDLE_DEFAULT = 900
IDLE_RANGE = (60, 3600)
DELETED_DAYS = 30
SPEND_DAYS = 400
SPEND_LIMIT = 2000
AUDIT_LIMIT = 500
LIST_LIMIT = 50
MAX_MINOR = 10**9  # Amounts are integers in minor units (cents); one currency per wallet.
MAX_SITES = 8
DAY = 86400
PURCHASE_OFF_CONFIRM = "NO PURCHASE CHECKS"
# "copy": the host puts a login's value on the Windows clipboard itself (wallet_clipboard.py).
PURPOSES = frozenset({"fill", "redact", "copy"})
COPY_FIELDS = frozenset({"username", "password", "totp_code"})
# Copy password asks for the master passphrase again unless it was checked this recently.
PHRASE_WINDOW = 120
KINDS = ("login", "card", "address")
PASSPHRASE_KINDS = frozenset({"card"})
_KEEP = object()  # set_limits: no day limit given, so the Wallet keeps its own.
LOCK_RETRY_CAP = 900
LOCK_AFTER_FAILURES = 5

FIELDS: dict[str, tuple[str, str]] = {
    "username": ("login", "username"),
    "password": ("login", "password"),
    # The one-time code: computed from the login's setup key when it is used, never stored.
    "totp_code": ("login", "totp"),
    "card_number": ("card", "number"),
    "card_holder": ("card", "holder"),
    "card_expiry": ("card", "expiry"),
    "address_name": ("address", "name"),
    "address_line1": ("address", "line1"),
    "address_line2": ("address", "line2"),
    "address_city": ("address", "city"),
    "address_region": ("address", "region"),
    "address_postal": ("address", "postal"),
    "address_country": ("address", "country"),
    "address_phone": ("address", "phone"),
    "address_email": ("address", "email"),
}
REFUSED_FIELDS = {
    "card_cvc": "The security code is typed on the purchase approval card. It is never stored.",
}
# Sign-in rows (1.2 chunk two): a recovery key made or used, Windows Hello turned on or off. Their
# handle is "" (no item); no value is ever in them. An older build refuses a Wallet holding one
# (help: going back), as it refuses a code fill's row.
SIGN_IN_FIELDS = frozenset({"recovery_key", "windows_hello"})
SIGN_IN_OUTCOMES = frozenset({"created", "used", "turned_on", "turned_off"})
AUDIT_FIELDS = frozenset(FIELDS) | {"purchase"} | SIGN_IN_FIELDS
AUDIT_OUTCOMES = (
    frozenset(
        {
            "filled",
            "approved",
            "denied",
            "expired",
            "unbound",
            "paused",
            "purchase_approved",
            "purchase_refused",
            "limit_reached",
        }
        | {f"refused:{code}" for code in ("field", "page", "window", "lockdown", "tainted", "value")}
    )
    | SIGN_IN_OUTCOMES
)

CORRUPT = "The Wallet could not be verified; it was not changed."
UNREADABLE = "The Wallet could not be read; it was not changed."
WINDOWS = "Windows could not unlock the Wallet. Nothing was changed."
MSG_WRONG_UNLOCK = "The Wallet could not be unlocked. Check the passphrase and try again."
MSG_NEEDS_PHRASE = "This Wallet needs its master passphrase."
LOCKED = "Unlock the Wallet first."
IDLE_LOCKED = "The Wallet locked after a while without use. Unlock it again."
FULL = "The Wallet is full. Delete or purge some items first."
MSG_PHRASE_FIRST = "Set a master passphrase before saving a card."
SAVE_FAILED = "The Wallet could not be saved. Nothing was changed; check free disk space and access, then try again."
NO_FILE = "There is no Wallet here yet."
ASIDE_OPEN = "Lock the Wallet first, then start a new one."
ASIDE_FAILED = (
    "The Wallet's file couldn't be moved, so nothing was changed. Close other programs that use it, then try again."
)
NO_ITEM = "No such Wallet item."
CARD_NUMBER_IN_LABEL = "A label can't hold a card number."
PHRASE_AGAIN = "Enter your master passphrase to copy this password."
# A code copy asks exactly when a password copy does (WALLETTOTP): the same passphrase window.
PHRASE_AGAIN_CODE = "Enter your master passphrase to copy this code."
PHRASE_WRONG = "That isn't your master passphrase. Nothing was copied."
# Show code asks exactly when Copy code does (review L6): the same passphrase window.
PHRASE_SHOW_CODE = "Enter your master passphrase to show this code."
PHRASE_WRONG_SHOW = "That isn't your master passphrase. No code was shown."
PHRASE_CODE = "wallet_passphrase"
COPY_LOGIN_ONLY = "Only a login's username, password or code can be copied."
NO_PHRASE = "This Wallet has no master passphrase."
NO_VALUE = "This item has no value for that field."
CODE_PURPOSES = frozenset({"fill", "copy"})  # A one-time code is never held for masking.
# More ways to open the Wallet (1.2 chunk two): a recovery key and Windows Hello. Fixed texts.
SIGN_IN_NEEDS_PHRASE = "A recovery key and Windows Hello need a Wallet with a master passphrase."
PHRASE_SIGN_IN = "Enter your master passphrase to change how the Wallet opens."
PHRASE_WRONG_SIGN_IN = "That isn't your master passphrase. Nothing was changed."
RECOVERY_WRONG = "That recovery key doesn't open this Wallet. Check it and try again."
RECOVERY_NONE = "This Wallet has no recovery key."
RECOVERY_UNUSABLE = "The recovery key can't be used on this Wallet. Unlock it with your passphrase."
RECOVERING = "Choose a new master passphrase first. Nothing else works until you do."
NOT_RECOVERING = "Change the passphrase with your current one, under Limits and purchases."
HELLO_NONE = "Windows Hello isn't turned on for this Wallet."
HELLO_NOT_READY = (
    "Windows Hello unlocks the Wallet after you've typed your passphrase once since Foldmate"
    " started. Use your passphrase."
)
HELLO_WRONG = "Windows Hello's answer didn't match this Wallet. Use your passphrase."
HELLO_KEY_KIND = "Windows Hello on this PC uses a kind of key the Wallet can't use."
HELLO_AGAIN = (
    "Windows Hello couldn't be set up, and the earlier setup no longer works, so it was turned off."
    " Turn Windows Hello on again."
)
HELLO_FAILED = "Windows Hello didn't answer. Try again, or use your passphrase."
HELLO_SCHEME = (
    "Windows Hello on this PC signs in a way the Wallet can't check, so it can't be turned on."
    " Nothing was changed."
)
HELLO_BLOCKED = (
    "Windows Hello is paused after three failed tries. Unlock with your passphrase to use it again."
)
HELLO_MODES = ("always", "session")  # "always" is the owner's default (2026-11-12).
# Windows Hello's quick unlock: the held copy of K lasts at most this long after the passphrase was
# last typed, and goes after this many failed Hello checks in a row.
HELLO_HOLD = 12 * 3600
HELLO_FAILURES = 3
CHALLENGE_BYTES = 32
MIN_RSA_BITS = 2048
RECOVERING_CODE = "wallet_recovering"


class WalletError(StateError):
    """A Wallet refusal or failure. The text is fixed; it never repeats what was typed."""


class WalletLocked(WalletError):
    """The Wallet is locked (never unlocked, locked by hand, or idle): nothing is read or written."""


class WalletPhraseNeeded(WalletError):
    """Copy password needs the master passphrase typed again (PHRASE_WINDOW). The page asks for it."""

    code = PHRASE_CODE


class WalletRecovering(WalletError):
    """The Wallet was opened with its recovery key: until a new master passphrase is chosen
    (reset_passphrase), nothing but that and Lock works. The page shows the new-passphrase form."""

    code = RECOVERING_CODE


class _Wrong(Exception):
    """A passphrase that did not open the key. Counted toward the retry wait."""


class Clock:
    """The real clocks. Tests pass a fake with the same two methods."""

    def monotonic(self) -> float:
        return time.monotonic()

    def wall(self) -> float:
        return time.time()


def requires_passphrase(kind: str) -> bool:
    """THE policy for which item kinds need the master passphrase before they are stored."""
    return kind in PASSPHRASE_KINDS


def check_passphrase(passphrase: Any) -> None:
    """THE policy for the passphrase's length: 16 to 256 characters after Unicode normalisation,
    the rule backup_format.py uses. Changing the policy means changing this function only."""
    if not isinstance(passphrase, str):
        raise WalletError("Use a master passphrase of 16 to 256 characters.")
    length = len(unicodedata.normalize("NFC", passphrase))
    if not PASSPHRASE_RANGE[0] <= length <= PASSPHRASE_RANGE[1]:
        raise WalletError("Use a master passphrase of 16 to 256 characters.")


class _Session:
    """One unlock. Locking marks it dead, so every Secret from it refuses to give its value."""

    __slots__ = ("alive",)

    def __init__(self) -> None:
        self.alive = True


class Secret:
    """A value the host may type into a field. It is masked in text and refuses to be stored,
    copied, pickled or serialised; ``use()`` gives the value to the host alone while unlocked."""

    __slots__ = ("_session", "_value", "field", "handle", "purpose")

    def __init__(
        self, value: str, session: _Session, purpose: str, handle: str, field: str
    ) -> None:
        self._value = value
        self._session = session
        self.purpose = purpose
        self.handle = handle
        self.field = field

    def use(self) -> str:
        if not self._session.alive:
            raise WalletLocked(LOCKED)
        return self._value

    def __repr__(self) -> str:
        return "<Wallet value: masked>"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return "<Wallet value: masked>"

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise TypeError("A Wallet value cannot be pickled.")

    def __copy__(self) -> Any:
        raise TypeError("A Wallet value cannot be copied.")

    def __deepcopy__(self, memo: Any) -> Any:
        raise TypeError("A Wallet value cannot be copied.")


@dataclass(frozen=True)
class _Header:
    mode: int
    file_id: bytes
    salt: bytes
    wrapped: bytes
    prefix: bytes  # Everything before the body: magic through the wrapped key.
    body: bytes  # nonce || sealed document, as last written.


_HEADER_FIXED = len(MAGIC) + 1 + 16 + 16 + 4
_HANDLE = re.compile(r"[0-9a-f]{32}")
_LABEL_NUMBER = re.compile(r"[0-9](?:[ \-]?[0-9]){12,18}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LABEL_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TLD = re.compile(r"[a-z]{2,}|xn--[a-z0-9-]{1,59}")
# Names that are never a public site: reserved or local (design 3.1: localhost is refused).
NON_PUBLIC_TLDS = frozenset({"localhost", "local", "internal", "test", "invalid", "onion"})
_EXPIRY = re.compile(r"\s*(0[1-9]|1[0-2])\s*/\s*([0-9]{2}|[0-9]{4})\s*")
_EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]{1,200}\.[^@\s]{2,}")
_PHONE = re.compile(r"\+?[0-9 ()\-]{4,32}")
_POSTAL = re.compile(r"[A-Za-z0-9 \-]{1,20}")
_COUNTRY = re.compile(r"[A-Z]{2}")
_CURRENCY = re.compile(r"[A-Z]{3}")

ITEM_KEYS: dict[str, tuple[str, ...]] = {
    "login": ("username", "password"),
    "card": ("number", "holder", "expiry"),
    "address": ("name", "line1", "line2", "city", "region", "postal", "country", "phone", "email"),
}
REQUIRED: dict[str, tuple[str, ...]] = {
    "login": ("password",),
    "card": ("number", "holder", "expiry"),
    "address": ("line1",),
}


def _refuse(name: str) -> WalletError:
    return WalletError(f"Check the {name} field.")


def _text(name: str, value: Any, limit: int, *, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise _refuse(name)
    text = unicodedata.normalize("NFC", value).strip()
    if _CONTROL.search(text) or len(text) > limit or (required and not text):
        raise _refuse(name)
    return text


def _password(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 256 or _CONTROL.search(value):
        raise _refuse("password")
    return value


def _label(value: Any) -> str:
    text = _text("label", value, 80, required=True)
    for match in _LABEL_NUMBER.finditer(text):
        number = digits(match.group())
        if luhn_valid(number):
            raise WalletError(CARD_NUMBER_IN_LABEL)
    return text


def host_of(value: Any) -> str:
    """The exact public host an item may bind to: lowercase ASCII, no scheme, port, path, user,
    IP literal or single-label name. "www." is the same host as the bare name.

    The name is mapped as a browser maps it (UTS 46, non-transitional), so "ß" stays "ß" and
    "faßbook.com" is its own host, not "fassbook.com" (the IDNA 2003 codec would fold it: a
    lookalike). Two trailing dots are refused; one is the root label and is dropped."""
    if not isinstance(value, str) or not 1 <= len(value) <= 300:
        raise _refuse("site")
    text = unicodedata.normalize("NFC", value).strip().lower()
    if any(ch in text for ch in "/:@?#[]*\\ \t\r\n"):
        raise _refuse("site")
    try:
        ascii_host = idna.encode(text, uts46=True).decode("ascii")
    except (UnicodeError, ValueError):
        raise _refuse("site") from None
    if ascii_host.endswith("."):
        ascii_host = ascii_host[:-1]
    if ascii_host.startswith("www."):
        ascii_host = ascii_host[4:]
    labels = ascii_host.split(".")
    if (
        len(ascii_host) > 253
        or len(labels) < 2
        or not all(_LABEL_HOST.fullmatch(part) for part in labels)
        or not _TLD.fullmatch(labels[-1])
        or labels[-1] in NON_PUBLIC_TLDS
    ):
        raise _refuse("site")
    return ascii_host


def _sites(value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_SITES:
        raise _refuse("sites")
    return sorted({host_of(item) for item in value})


def _card_number(value: Any) -> str:
    if not isinstance(value, str):
        raise _refuse("number")
    number = re.sub(r"[ \-]", "", value)
    if not re.fullmatch(r"[0-9]{13,19}", number) or not luhn_valid(number):
        raise _refuse("number")
    return number


def _expiry(value: Any) -> str:
    match = _EXPIRY.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise _refuse("expiry")
    return f"{match.group(1)}/{match.group(2)[-2:]}"


def _optional(name: str, pattern: re.Pattern[str], value: Any, limit: int) -> str:
    text = _text(name, value, limit)
    if text and not pattern.fullmatch(text):
        raise _refuse(name)
    return text


def _country(value: Any) -> str:
    text = _text("country", value, 2).upper()
    if text and not _COUNTRY.fullmatch(text):
        raise _refuse("country")
    return text


def _email(value: Any) -> str:
    text = _text("email", value, 254)
    if text and not _EMAIL.fullmatch(text):
        raise _refuse("email")
    return text


def _totp(value: Any) -> dict[str, Any] | None:
    """A two-factor setup key or otpauth:// link, as stored (wallet_totp.parse). Blank or null is
    no key: an update that sends null removes the saved key. A key the rules refuse is one fixed text."""
    if value is None or value == "":
        return None
    try:
        return wallet_totp.parse(value)
    except ValueError:
        raise WalletError(wallet_totp.REFUSED) from None


CLEANERS: dict[str, dict[str, Callable[[Any], Any]]] = {
    "login": {
        "username": lambda v: _text("username", v, 256),
        "password": _password,
        "totp": _totp,
    },
    "card": {
        "number": _card_number,
        "holder": lambda v: _text("holder", v, 100, required=True),
        "expiry": _expiry,
    },
    "address": {
        "name": lambda v: _text("name", v, 100),
        "line1": lambda v: _text("line1", v, 200, required=True),
        "line2": lambda v: _text("line2", v, 200),
        "city": lambda v: _text("city", v, 100),
        "region": lambda v: _text("region", v, 100),
        "postal": lambda v: _optional("postal", _POSTAL, v, 20),
        "country": _country,
        "phone": lambda v: _optional("phone", _PHONE, v, 32),
        "email": _email,
    },
}


def _clean(kind: str, fields: Any) -> dict[str, Any]:
    """The stored values for the fields given. Anything the kind does not have is refused, and
    so is a CVC in any form: the security code is never stored."""
    if not isinstance(fields, dict):
        raise _refuse("item")
    cleaned: dict[str, Any] = {}
    for name, value in fields.items():
        if name in ("cvc", "card_cvc"):
            raise WalletError(REFUSED_FIELDS["card_cvc"])
        if name == "label":
            cleaned["label"] = _label(value)
        elif name == "sites":
            cleaned["sites"] = _sites(value)
        elif name in CLEANERS[kind]:
            cleaned[name] = CLEANERS[kind][name](value)
        else:
            raise WalletError("That field is not part of this kind of item.")
    return cleaned


def _complete(item: dict[str, Any]) -> None:
    """Checks what an item needs once it is whole, and fills in the card's brand."""
    kind = item["kind"]
    if not item.get("label"):
        raise _refuse("label")
    if kind in ("login", "card") and not item.get("sites"):
        raise _refuse("sites")
    for key in REQUIRED[kind]:
        if not item.get(key):
            raise _refuse(key)
    if kind == "card":
        item["brand"] = brand_of(item["number"])


def _new_item(kind: str, fields: dict[str, Any], now: int) -> dict[str, Any]:
    """One item as the Wallet stores it: a new handle, each field cleaned by _clean, the rest
    checked by _complete. Raises WalletError when the Wallet would refuse the fields."""
    item: dict[str, Any] = {
        "handle": secrets.token_hex(16),
        "kind": kind,
        "sites": [],
        "label": "",
        "created": now,
        "updated": now,
        "last_used": None,
        "fill_count": 0,
    }
    for key in ITEM_KEYS[kind]:
        item.setdefault(key, "")
    item |= _clean(kind, fields)
    if item.get("totp") is None:  # No two-factor key: the item has no "totp" at all.
        item.pop("totp", None)
    _complete(item)
    return item


def checked(kind: str, fields: dict[str, Any]) -> dict[str, Any]:
    """The stored form of an item the fields would make, checked as add() checks them. Nothing is
    written; a refused field raises WalletError with the same fixed text add() gives."""
    if kind not in KINDS:
        raise WalletError("That is not a kind of Wallet item.")
    return _new_item(kind, fields, 0)


def _settings(
    currency: Any, per_purchase: Any, monthly: Any, idle_seconds: Any, daily: Any = None
) -> dict[str, Any]:
    _check_limits(currency, per_purchase, monthly, daily)
    _check_idle(idle_seconds)
    return {
        "currency": currency,
        "per_purchase": per_purchase,
        "daily": daily,
        "monthly": monthly,
        "idle_seconds": idle_seconds,
        "purchase_check": True,
        # The user's opt-out (2026-10-22): in Full access, purchases within the limits need no
        # card. Off by default; the limits, binding and save-box rules still apply.
        "full_access_no_ask": False,
    }


def _check_limits(currency: Any, per_purchase: Any, monthly: Any, daily: Any = None) -> None:
    if not isinstance(currency, str) or not _CURRENCY.fullmatch(currency):
        raise WalletError("Use a three-letter currency code, such as USD.")
    for value in (per_purchase, daily, monthly):
        if value is not None and (type(value) is not int or not 1 <= value <= MAX_MINOR):
            raise WalletError("Limits are whole amounts above zero.")
    if per_purchase is not None and monthly is not None and monthly < per_purchase:
        raise WalletError("The monthly limit must be at least the per-purchase limit.")
    if daily is not None and per_purchase is not None and daily < per_purchase:
        raise WalletError("The day limit must be at least the per-purchase limit.")
    if daily is not None and monthly is not None and monthly < daily:
        raise WalletError("The monthly limit must be at least the day limit.")


def _check_idle(seconds: Any) -> None:
    if type(seconds) is not int or not IDLE_RANGE[0] <= seconds <= IDLE_RANGE[1]:
        raise WalletError("The idle lock is between 60 seconds and one hour.")


def _fresh(settings: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "settings": settings,
        "items": [],
        "deleted": [],
        "audit": [],
        "spend": [],
    }


def _ledger_minor(saved: int, zero_decimal: bool) -> int:
    """A saved spend in minor units. 0.5.0 saved zero-decimal amounts (JPY, KRW, VND, IDR) in
    whole units; 0.5.1 saves them in hundredths, always a multiple of 100 (wallet_purchase._minor).
    So a saved amount that is not a multiple of 100 is a 0.5.0 record, read in whole units. A
    0.5.0 record that is a multiple of 100 looks the same as a 0.5.1 one, so it is read as saved."""
    if zero_decimal and saved % 100:
        return saved * 100
    return saved


def _body_aad(mode: int, file_id: bytes) -> bytes:
    return MAGIC + bytes([mode]) + file_id


def _inner_aad(file_id: bytes, salt: bytes) -> bytes:
    return MAGIC + bytes([1]) + file_id + salt


def _seal(key: bytes, aad: bytes, doc: dict[str, Any]) -> bytes:
    plain = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plain.encode("utf-8"), aad)


def _derive(passphrase: str, salt: bytes) -> bytes:
    text = unicodedata.normalize("NFC", passphrase).encode("utf-8")
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(text)


def _parse(data: bytes) -> _Header:
    if len(data) > MAX_FILE or len(data) < _HEADER_FIXED + 12 + 16 or not data.startswith(MAGIC):
        raise WalletError(CORRUPT)
    mode = data[len(MAGIC)]
    size = int.from_bytes(data[46:50], "big")
    if mode not in (0, 1) or not 1 <= size <= MAX_WRAPPED:
        raise WalletError(CORRUPT)
    end = _HEADER_FIXED + size
    if len(data) < end + 12 + 16:
        raise WalletError(CORRUPT)
    salt = data[30:46]
    if mode == 0 and salt != bytes(16):
        raise WalletError(CORRUPT)
    return _Header(
        mode=mode,
        file_id=data[14:30],
        salt=salt,
        wrapped=data[50:end],
        prefix=data[:end],
        body=data[end:],
    )


def _validate_item(item: Any, *, deleted: bool) -> None:
    if not isinstance(item, dict) or not isinstance(item.get("handle"), str):
        raise WalletError(CORRUPT)
    kind = item.get("kind")
    if kind not in KINDS or not _HANDLE.fullmatch(item["handle"]):
        raise WalletError(CORRUPT)
    keys = {"handle", "kind", "label", "sites", "created", "updated", "last_used", "fill_count"}
    keys |= set(ITEM_KEYS[kind]) | ({"brand"} if kind == "card" else set())
    keys |= {"deleted_at"} if deleted else set()
    # A login may hold a two-factor key (WALLETTOTP); no other kind may.
    optional = {"totp"} if kind == "login" else set()
    if set(item) - optional != keys:
        raise WalletError(CORRUPT)
    if "totp" in item:
        try:
            if wallet_totp.checked_stored(item["totp"]) != item["totp"]:
                raise ValueError
        except ValueError:
            raise WalletError(CORRUPT) from None
    for name in ("created", "updated", "fill_count"):
        if type(item[name]) is not int:
            raise WalletError(CORRUPT)
    if item["last_used"] is not None and type(item["last_used"]) is not int:
        raise WalletError(CORRUPT)
    fields = {name: item[name] for name in ITEM_KEYS[kind] if name in item}
    if any(not isinstance(value, str) for value in fields.values()):
        raise WalletError(CORRUPT)
    try:
        cleaned = _clean(kind, {"label": item["label"], "sites": item["sites"]} | fields)
        for name in ("sites", "label"):
            if cleaned[name] != item[name]:
                raise WalletError(CORRUPT)
        for name in fields:
            if CLEANERS[kind][name](item[name]) != item[name]:
                raise WalletError(CORRUPT)
    except (WalletError, KeyError, TypeError):
        raise WalletError(CORRUPT) from None


def _validate_doc(doc: Any) -> None:
    if not isinstance(doc, dict) or set(doc) != {
        "version",
        "settings",
        "items",
        "deleted",
        "audit",
        "spend",
    }:
        raise WalletError(CORRUPT)
    if doc["version"] != 1 or not isinstance(doc["settings"], dict):
        raise WalletError(CORRUPT)
    settings = doc["settings"]
    if set(settings) != {
        "currency",
        "per_purchase",
        "daily",
        "monthly",
        "idle_seconds",
        "purchase_check",
        "full_access_no_ask",
    }:
        raise WalletError(CORRUPT)
    try:
        _settings(
            settings["currency"],
            settings["per_purchase"],
            settings["monthly"],
            settings["idle_seconds"],
            settings["daily"],
        )
    except WalletError:
        raise WalletError(CORRUPT) from None
    if (
        type(settings["purchase_check"]) is not bool
        or type(settings["full_access_no_ask"]) is not bool
    ):
        raise WalletError(CORRUPT)
    for name in ("items", "deleted", "audit", "spend"):
        if not isinstance(doc[name], list):
            raise WalletError(CORRUPT)
    if len(doc["items"]) + len(doc["deleted"]) > MAX_ITEMS or len(doc["audit"]) > AUDIT_LIMIT:
        raise WalletError(CORRUPT)
    for item in doc["items"]:
        _validate_item(item, deleted=False)
    for item in doc["deleted"]:
        _validate_item(item, deleted=True)
    for row in doc["audit"]:
        if (
            not isinstance(row, dict)
            or set(row) != {"at", "handle", "field", "site", "outcome"}
            or row["field"] not in AUDIT_FIELDS
            or row["outcome"] not in AUDIT_OUTCOMES
        ):
            raise WalletError(CORRUPT)
    for row in doc["spend"]:
        if (
            not isinstance(row, dict)
            or set(row) != {"id", "at", "host", "minor", "state"}
            or row["state"] not in ("approved", "released")
        ):
            raise WalletError(CORRUPT)


def _iso(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_handle(handle: Any) -> None:
    if not isinstance(handle, str) or not _HANDLE.fullmatch(handle):
        raise WalletError(NO_ITEM)


def _index(rows: list[dict[str, Any]], handle: str) -> int:
    for index, row in enumerate(rows):
        if row["handle"] == handle:
            return index
    raise WalletError(NO_ITEM)


def _find(rows: list[dict[str, Any]], handle: str) -> dict[str, Any]:
    return rows[_index(rows, handle)]


# The password check (health). It returns flags and counts only: no password, username or site
# leaves these helpers, and nothing is stored (values are compared in memory and dropped).
WEAK_SHORT = 10  # Shorter than this is weak.
WEAK_MEDIUM = 14  # Shorter than this, with fewer than WEAK_KINDS kinds of character, is weak.
WEAK_KINDS = 3
HINT_MIN = 4  # A username or site name this long or longer must not appear in the password.
_CHAR_KINDS = (
    re.compile(r"[a-z]"),
    re.compile(r"[A-Z]"),
    re.compile(r"[0-9]"),
    re.compile(r"[^a-zA-Z0-9]"),
)
# Common passwords, typed in by hand from widely published top-password lists. No file is read
# and nothing is fetched. Compared in lowercase, whole.
# fmt: off
COMMON_PASSWORDS = frozenset(
    {
        "123456", "password", "123456789", "12345678", "12345", "1234567", "1234567890", "1234",
        "qwerty", "111111", "123123", "abc123", "password1", "password123", "password1!",
        "iloveyou", "1q2w3e4r", "1q2w3e4r5t", "qwertyuiop", "qwerty123", "qwerty1", "000000",
        "654321", "666666", "987654321", "121212", "123321", "112233", "111222", "222222",
        "333333", "555555", "777777", "888888", "999999", "11111111", "12341234", "1qaz2wsx",
        "1qazxsw2", "qazwsx", "zaq12wsx", "asdfgh", "asdfghjkl", "zxcvbnm", "zxcvbn", "qwertyui",
        "monkey", "monkey123!", "dragon", "letmein", "letmein1", "letmein1!", "trustno1", "master",
        "shadow", "sunshine", "princess", "football", "baseball", "soccer", "hockey", "batman",
        "superman", "starwars", "michael", "jennifer", "jordan", "jessica", "hunter", "ranger",
        "buster", "harley", "tigger", "charlie", "andrew", "thomas", "robert", "daniel", "matthew",
        "joshua", "hannah", "ashley", "amanda", "chelsea", "summer", "flower", "rainbow", "pokemon",
        "hello", "hello123", "welcome", "welcome1", "welcome1!", "welcome123", "login", "admin",
        "admin123", "administrator", "root", "guest", "changeme", "default", "test", "test123",
        "secret", "secret1", "internet", "computer", "cookie", "banana", "orange", "purple",
        "silver", "golden", "tiger", "lovely", "forever", "dolphin", "butterfly", "lakers",
        "cowboys", "eagles", "steelers", "patriots", "yankees", "corvette", "mustang", "guitar",
        "sparky", "ginger", "pepper", "cheese", "maggie", "merlin", "killer", "matrix", "thunder",
        "austin", "dallas", "taylor", "monitor", "montana", "moscow", "access", "freedom",
        "whatever", "nothing", "abcdef", "abcd1234", "a1b2c3", "1234abcd", "aaaaaa", "qwe123",
        "123qwe", "asdf1234", "passw0rd", "p@ssw0rd", "p@ssword", "pass123", "pass1234",
        "mobilemail", "biteme", "iloveu", "loveyou", "george", "michelle", "computer1",
        "iloveyou1!",
    }
)
# fmt: on


def _weak(item: dict[str, Any]) -> bool:
    """Easy to guess: too short, few kinds of character, a common password, or built from the
    login's own username or a site name (four characters or more)."""
    password = item["password"]
    if len(password) < WEAK_SHORT:
        return True
    kinds = sum(bool(pattern.search(password)) for pattern in _CHAR_KINDS)
    if kinds < WEAK_KINDS and len(password) < WEAK_MEDIUM:
        return True
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return True
    names = [item.get("username") or ""]
    for site in item["sites"]:
        # host_of() gives at least two labels: "gist.github.com" also checks "github".
        names += [site, site.split(".")[-2]]
    return any(len(name) >= HINT_MIN and name.lower() in lowered for name in names)


def _in_text(value: str) -> bool:
    """Whether a login's value is matched in text by the redactor: not one of COMMON_PASSWORDS
    (the redactor itself leaves out values under its MIN_TEXT)."""
    return value.lower() not in COMMON_PASSWORDS


def _reused_handles(logins: list[dict[str, Any]]) -> set[str]:
    """The handles of the logins whose password is another login's password too. The passwords are
    grouped by their bytes in memory, for this call only: one pass, not a compare of every pair
    (WALLETTOTP: 600 ms for 1,000 long logins as pairs). Nothing is hashed for storage or kept."""
    groups: dict[bytes, list[str]] = {}
    for item in logins:
        groups.setdefault(item["password"].encode("utf-8"), []).append(item["handle"])
    return {handle for handles in groups.values() if len(handles) > 1 for handle in handles}


class Wallet:
    """The Wallet of one profile folder. Every public call checks the idle lock first."""

    def __init__(
        self,
        root: Path,
        *,
        protect: Callable[..., bytes] = dpapi,
        clock: Any = None,
        listener: Callable[[Any, str], None] | None = None,
        memory: tuple[Callable[[bytes], bytes], Callable[[bytes], bytes]] | None = None,
    ) -> None:
        root = Path(root)
        if not root.is_absolute() or ".." in root.parts:
            raise WalletError("The Wallet needs an absolute folder without '..' in it.")
        self.root = root
        self._protect_fn = protect
        # Windows Hello's held copy of K: protect and unprotect for this process only (wallet_memory,
        # CryptProtectMemory). Tests hand fakes, as they do for DPAPI.
        if memory is None:
            from bot_shell import wallet_memory

            memory = (wallet_memory.protect, wallet_memory.unprotect)
        self._memory_protect, self._memory_unprotect = memory
        # Whether a held copy may be kept now (the host sets it: not under lockdown).
        self.hold_allowed: Callable[[], bool] = lambda: True
        self._clock = clock or Clock()
        # Told "unlock", "change" (an item, a limit or a setting was saved) and "lock" (by hand, by
        # the idle lock, or at Quit), with the Wallet itself: the host holds its values from these
        # (wallet_session.follow). Nothing is read or written by the listener.
        self._listener = listener
        self._lock = threading.RLock()
        self._key: bytearray | None = None
        self._hdr: _Header | None = None
        self._doc: dict[str, Any] | None = None
        self._session: _Session | None = None
        self._unlocked = False
        self._touched = 0.0
        # The model's use (untouched): this thread's calls don't refresh the idle timer.
        self._quiet = threading.local()
        # When the master passphrase was last checked and found right (monotonic), or None. A lock
        # of any kind clears it (_drop): Copy password asks again after an idle lock.
        self._phrase_at: float | None = None
        self._failures = 0
        self._retry_at = 0.0
        # Opened with the recovery key: only reset_passphrase() and lock() work (_require).
        self._recovering = False
        # The recovery keys made in this unlock, held only to be masked like a password (register_values)
        # until the lock; never written, never sent again. Python can't wipe a str: see the module's limits.
        self._shown_keys: list[str] = []
        # Windows Hello's quick unlock (see the module's text). _held: K protected for this process
        # only, kept across an idle lock; _held_id: the file id it belongs to. _hold_ok: a held copy
        # may be made at the next idle lock (set by the passphrase typed at an unlock, cleared by
        # Lock now, a passphrase change, Hello off, failures). _typed_at: when the passphrase was
        # last typed and found right (monotonic). A Hello unlock or confirm never sets it.
        self._held: bytes | None = None
        self._held_id: bytes | None = None
        self._hold_ok = False
        self._typed_at: float | None = None
        self._hello_failures = 0
        # A recovery slot dropped (stale, or not vouched for by the passphrase): the page says so once.
        self._recovery_lost = False

    # Files, keys and the idle lock.

    def _path(self) -> Path:
        # Imported here: profiles reaches container_engine, a Windows-only module, and the
        # desktop service imports the Wallet's tools at start (test_win_compat_292).
        from bot_shell.profiles import safe_path

        try:
            return safe_path(self.root, FILE)
        except StateError:
            raise WalletError("The Wallet's folder can't be used.") from None

    def exists(self) -> bool:
        return self._path().is_file()

    def _read(self) -> bytes:
        path = self._path()
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            raise WalletError(NO_FILE) from None
        except OSError:
            raise WalletError(UNREADABLE) from None
        if size > MAX_FILE:
            raise WalletError(CORRUPT)
        try:
            return path.read_bytes()
        except OSError:
            raise WalletError(UNREADABLE) from None

    def _write(self, blob: bytes) -> None:
        if len(blob) > MAX_FILE:
            raise WalletError(FULL)
        try:
            atomic_write(self._path(), blob)
        except (OSError, StateError):
            raise WalletError(SAVE_FAILED) from None

    def _protect_bytes(self, data: bytes) -> bytes:
        try:
            return self._protect_fn(data)
        except Exception:
            raise WalletError(WINDOWS) from None

    def _unprotect(self, data: bytes) -> bytes:
        try:
            return self._protect_fn(data, decrypt=True)
        except Exception:
            raise WalletError(WINDOWS) from None

    def _make_header(
        self, mode: int, passphrase: str | None, file_id: bytes, key: bytes
    ) -> _Header:
        # A recovery key and Windows Hello wrap K again in wallet.slots (wallet_slots.py), not here:
        # this header, and so an older build's reading of it, is unchanged.
        if mode == 0:
            salt = bytes(16)
            wrapped = self._protect_bytes(key)
        else:
            if not isinstance(passphrase, str):
                raise WalletError(MSG_NEEDS_PHRASE)
            salt = secrets.token_bytes(16)
            nonce = secrets.token_bytes(12)
            inner = nonce + AESGCM(_derive(passphrase, salt)).encrypt(
                nonce, key, _inner_aad(file_id, salt)
            )
            wrapped = self._protect_bytes(inner)
        prefix = MAGIC + bytes([mode]) + file_id + salt + len(wrapped).to_bytes(4, "big") + wrapped
        return _Header(mode, file_id, salt, wrapped, prefix, b"")

    def _unwrap(self, header: _Header, passphrase: Any) -> bytes:
        """The key K from a header. A wrong passphrase raises _Wrong; a Windows failure raises
        WalletError."""
        if header.mode == 0:
            key = self._unprotect(header.wrapped)
            if len(key) != 32:
                raise WalletError(CORRUPT)
            return key
        if passphrase is None:
            raise WalletError(MSG_NEEDS_PHRASE)
        if not isinstance(passphrase, str):
            raise _Wrong
        inner = self._unprotect(header.wrapped)
        if len(inner) != 12 + 32 + 16:
            raise WalletError(CORRUPT)
        try:
            return AESGCM(_derive(passphrase, header.salt)).decrypt(
                inner[:12], inner[12:], _inner_aad(header.file_id, header.salt)
            )
        except InvalidTag:
            raise _Wrong from None

    def _check_backoff(self) -> None:
        now = self._clock.monotonic()
        if self._failures >= LOCK_AFTER_FAILURES and now < self._retry_at:
            wait = math.ceil(self._retry_at - now)
            raise i18n.error(
                WalletError, "wallet.wait_phrase", "Wait {n} seconds before trying the passphrase again.", n=wait
            )

    def _failed(self) -> None:
        self._failures += 1
        if self._failures >= LOCK_AFTER_FAILURES:
            steps = self._failures - LOCK_AFTER_FAILURES
            wait = min(LOCK_RETRY_CAP, 30 * 2**steps)
            self._retry_at = self._clock.monotonic() + wait

    def _install(
        self, key: bytes, header: _Header, doc: dict[str, Any], *, recovering: bool = False
    ) -> None:
        self._drop()
        self._key = bytearray(key)
        self._hdr = header
        self._doc = doc
        self._session = _Session()
        self._unlocked = True
        # Set before the listener hears "unlock": a recovering Wallet holds no values (register).
        self._recovering = recovering
        self._touched = self._clock.monotonic()
        self._notify("unlock")

    def _hold_now(self) -> bool:
        """Whether an idle lock happening now keeps a held copy of K for Windows Hello."""
        if not self._hold_ok or self._key is None or self._hdr is None or self._hdr.mode != 1:
            return False
        if self._recovering or self._typed_at is None:
            return False
        if self._clock.monotonic() - self._typed_at > HELLO_HOLD:
            return False
        try:
            if not self.hold_allowed():
                return False
        except Exception:
            return False
        record = self._slots(self._hdr).get("hello")
        return record is not None and record["mode"] == "session"  # "always" needs no held copy.

    def _forget_hold(self) -> None:
        """No held copy, and none at the next idle lock until the passphrase is typed at an unlock."""
        self._held = None
        self._held_id = None
        self._hold_ok = False

    def forget_quick_unlock(self) -> None:
        """Lockdown, or anything else that ends Windows Hello's quick unlock until the passphrase."""
        with self._lock:
            self._forget_hold()

    def _drop(self, *, idle: bool = False) -> None:
        was_open = self._unlocked
        # An idle lock (the timer, and only that) may keep K for Windows Hello, protected for this
        # process only. Any other lock, and any unlock (_install), leaves no held copy.
        self._held, self._held_id = None, None
        if idle and self._hold_now():
            assert self._key is not None and self._hdr is not None
            try:
                self._held = self._memory_protect(bytes(self._key))
                self._held_id = self._hdr.file_id
            except Exception:  # Windows couldn't: the passphrase opens it, as without Hello.
                self._held, self._held_id = None, None
        if self._key is not None:
            self._key[:] = bytes(len(self._key))
            self._key = None
        if self._session is not None:
            self._session.alive = False
            self._session = None
        self._doc = None
        self._unlocked = False
        self._phrase_at = None
        self._recovering = False
        self._shown_keys = []
        self._recovery_lost = False
        if was_open:
            self._notify("lock")

    def _notify(self, event: str) -> None:
        if self._listener is not None:
            self._listener(self, event)

    def _expire(self) -> bool:
        """Locks the Wallet when it has been idle too long. True when that just happened."""
        if not self._unlocked or self._doc is None:
            return False
        limit = self._doc["settings"]["idle_seconds"]
        if self._clock.monotonic() - self._touched > limit:
            self._drop(idle=True)
            return True
        return False

    def _require(self) -> None:
        if self._expire():
            raise WalletLocked(IDLE_LOCKED)
        if not self._unlocked:
            raise WalletLocked(LOCKED)
        if self._recovering:
            # Opened with the recovery key: lists, copies, fills, the tools and every change wait
            # for a new passphrase (reset_passphrase). Nothing refreshes the idle timer meanwhile.
            raise WalletRecovering(RECOVERING)
        if not getattr(self._quiet, "depth", 0):
            self._touched = self._clock.monotonic()

    @contextlib.contextmanager
    def untouched(self) -> Any:
        """The model's use (WalletTools, review L1): the calls made in this block, on this thread,
        check the idle lock as every call does, and never refresh the idle timer. Only the person's
        own use keeps the Wallet open, so a model working on its own can't keep it unlocked."""
        self._quiet.depth = getattr(self._quiet, "depth", 0) + 1
        try:
            yield
        finally:
            self._quiet.depth -= 1

    @property
    def unlocked(self) -> bool:
        with self._lock:
            self._expire()
            return self._unlocked

    def status(self) -> dict[str, Any]:
        """Whether a Wallet exists, is open, has a passphrase, is recovering, and which other ways
        to open it are set (a recovery key, Windows Hello): booleans only, never a value."""
        with self._lock:
            self._expire()
            header: _Header | None = None
            if self._unlocked and self._hdr is not None:
                header = self._hdr
            elif self.exists():
                try:
                    header = _parse(self._read())
                except WalletError:
                    header = None
            passphrase = None if header is None else header.mode == 1
            slots = self._slots(header) if header is not None else {}
            record = slots.get("hello")
            blocked = record is not None and self._hello_blocked(record)
            ready = False
            if record is not None and header is not None and not self._unlocked and not blocked:
                ready = record["mode"] == "always" or self._held_usable(header)
            return {
                "exists": self.exists(),
                "unlocked": self._unlocked,
                "passphrase": passphrase,
                "recovering": self._unlocked and self._recovering,
                "recovery": "recovery" in slots,
                "hello": record is not None,
                "hello_mode": None if record is None else record["mode"],
                # Paused after HELLO_FAILURES failed checks, until the passphrase is typed.
                "hello_blocked": blocked,
                # Locked, and Windows Hello can open it now: "always", or "session" with a held copy.
                "hello_ready": ready,
                # A recovery key that no longer works was removed: the page says so.
                "recovery_lost": self._unlocked and self._recovery_lost,
                # Fourth review: Windows Hello's entry is there but can't be read; Off makes it safe.
                "hello_damaged": record is None and "hello" in self._damaged(header),
            }


    def _held_usable(self, header: _Header) -> bool:
        """A held copy for this very file, within HELLO_HOLD of the passphrase. One past it goes."""
        if self._held is None or self._held_id != header.file_id or header.mode != 1:
            return False
        if self._typed_at is None or self._clock.monotonic() - self._typed_at > HELLO_HOLD:
            self._forget_hold()
            return False
        return True

    # Lifecycle: setup, unlock, lock, passphrase.

    def setup(
        self,
        *,
        passphrase: str | None = None,
        currency: str = "USD",
        per_purchase: int | None = None,
        monthly: int | None = None,
        idle_seconds: int = IDLE_DEFAULT,
        daily: int | None = None,
    ) -> None:
        """A new Wallet, unlocked. Without a passphrase it is Windows-account only (less safe)."""
        with self._lock:
            if self.exists():
                raise WalletError("A Wallet already exists here.")
            if passphrase is not None:
                check_passphrase(passphrase)
            settings = _settings(currency, per_purchase, monthly, idle_seconds, daily)
            key = secrets.token_bytes(32)
            file_id = secrets.token_bytes(16)
            mode = 0 if passphrase is None else 1
            header = self._make_header(mode, passphrase, file_id, key)
            doc = _fresh(settings)
            body = _seal(key, _body_aad(mode, file_id), doc)
            # Foldmate stopped between set_aside's two moves: the old Wallet's slots go beside it, not away.
            for stamp in sorted(self._aside_stamps(FILE) - self._aside_stamps(wallet_slots.FILE))[-1:]:
                self._slots_aside(stamp)
            # An earlier Wallet's slots (another file id) never open this one; they go now.
            self._save_slots(file_id, {})
            self._write(header.prefix + body)
            self._install(key, replace(header, body=body), doc)
            if mode == 1:
                self._phrase_at = self._typed_at = self._clock.monotonic()
                self._hold_ok = True

    def set_aside(self) -> None:
        """Start again when this Wallet can't be opened (a forgotten passphrase, a damaged file): its
        file, then wallet.slots, are renamed with today's date in the same folder, never deleted, and
        setup() can make a new one. Put back by hand, both names as they were, they are the old Wallet
        again. Refused while the Wallet is open, a recovery unlock included."""
        with self._lock:
            if self.unlocked:
                raise WalletError(ASIDE_OPEN)
            if not self.exists():
                raise WalletError(NO_FILE)
            stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(self._clock.wall()))
            try:
                self._path().rename(self.root / f"{FILE}.{stamp}")  # Windows refuses a name that is taken.
            except OSError:
                raise WalletError(ASIDE_FAILED) from None
            self._slots_aside(stamp)
            self._forget_hold()
            self._typed_at = None
            self._failures = self._hello_failures = 0  # They counted tries on the old file.
            self._retry_at = 0.0

    def _slots_aside(self, stamp: str) -> None:
        with contextlib.suppress(OSError, WalletError):  # Still there: the next setup() moves it.
            self._slots_path().rename(self.root / f"{wallet_slots.FILE}.{stamp}")

    def _aside_stamps(self, name: str) -> set[str]:
        return {
            path.name[len(name) + 1 :]
            for path in self.root.glob(f"{name}.*")
            if SET_ASIDE.fullmatch(path.name)
        }

    def unlock(self, passphrase: str | None = None) -> None:
        with self._lock:
            self._expire()
            if self._unlocked:
                self._require()
                return
            header = _parse(self._read())
            self._check_backoff()
            try:
                key = self._unwrap(header, passphrase)
            except _Wrong:
                self._failed()
                raise WalletError(MSG_WRONG_UNLOCK) from None
            doc = self._open_body(key, header)
            self._failures = 0
            self._install(key, header, doc)
            if header.mode == 1:
                # The passphrase typed: Windows Hello's quick unlock may follow an idle lock.
                self._phrase_at = self._typed_at = self._clock.monotonic()
                self._hold_ok = True
                self._clear_strikes()
                self._check_recovery(passphrase)

    def _open_body(self, key: bytes, header: _Header) -> dict[str, Any]:
        try:
            plain = AESGCM(key).decrypt(
                header.body[:12], header.body[12:], _body_aad(header.mode, header.file_id)
            )
            doc = json.loads(plain.decode("utf-8"))
        except (InvalidTag, ValueError):
            raise WalletError(CORRUPT) from None
        # Saved before the day limit (batches 397-401): no day limit, not corrupt.
        if isinstance(doc, dict) and isinstance(doc.get("settings"), dict):
            doc["settings"].setdefault("daily", None)
        _validate_doc(doc)
        return doc

    def lock(self) -> None:
        """Lock now (and at Quit): no held copy for Windows Hello; the passphrase opens it next."""
        with self._lock:
            self._forget_hold()
            self._drop()

    def _verify(self, passphrase: Any) -> None:
        """Checks the passphrase against the open key. A wrong one counts toward the wait."""
        self._check_backoff()
        if self._hdr is None or self._key is None:
            raise WalletError(LOCKED)
        try:
            key = self._unwrap(self._hdr, passphrase)
        except _Wrong:
            self._failed()
            raise WalletError(MSG_WRONG_UNLOCK) from None
        if not hmac.compare_digest(key, bytes(self._key)):
            self._failed()
            raise WalletError(MSG_WRONG_UNLOCK)
        self._failures = 0
        self._clear_strikes()  # The passphrase typed: Windows Hello may be tried again.
        self._phrase_at = self._typed_at = self._clock.monotonic()

    def confirm_passphrase(self, passphrase: Any) -> None:
        """The master passphrase typed again (Copy password). A wrong one counts toward the wait,
        as at unlock; a right one opens the PHRASE_WINDOW."""
        with self._lock:
            self._require()
            if self._hdr is None or self._hdr.mode != 1:
                raise WalletError(NO_PHRASE)
            try:
                self._verify(passphrase)
            except WalletError as exc:
                # Copy's own words for a wrong one; the wait after five stays as it is (L7).
                if str(exc) == MSG_WRONG_UNLOCK:
                    raise WalletError(PHRASE_WRONG) from None
                raise

    def _phrase_recent(self) -> bool:
        """Whether Copy password, Copy code or Show code may skip the passphrase (their only reader):
        a Windows-account-only Wallet has none to ask for (it opens with no passphrase either), else
        one checked within PHRASE_WINDOW, typed or answered by Windows Hello (confirm_with_hello).
        Nothing that changes how the Wallet opens or what it allows reads this: those need the
        passphrase typed in the request (_typed, _verify)."""
        assert self._hdr is not None
        if self._hdr.mode != 1:
            return True
        return (
            self._phrase_at is not None
            and self._clock.monotonic() - self._phrase_at <= PHRASE_WINDOW
        )

    def change_passphrase(self, current: str | None, new: str | None) -> None:
        """Sets, changes or removes the master passphrase. K changes with it (_rotate, second review):
        the body is sealed again and the header written in one write, the recovery slot is sealed
        again to the new K, a "session" Windows Hello entry stays, and an "always" one goes (its slot
        can't be made again without Windows' prompt: the person turns Hello on again). Removing the
        passphrase removes everything in wallet.slots. Removal is refused while cards exist."""
        with self._lock:
            self._require()
            assert self._hdr is not None and self._doc is not None and self._key is not None
            if self._hdr.mode == 1:
                if not isinstance(current, str):
                    raise WalletError("Enter the current passphrase.")
                self._verify(current)
            elif current is not None:
                raise WalletError("This Wallet has no passphrase to change.")
            if new is None:
                if any(
                    item["kind"] in PASSPHRASE_KINDS
                    for item in self._doc["items"] + self._doc["deleted"]
                ):
                    raise WalletError(
                        "Cards need the master passphrase. Delete and purge them first."
                    )
                mode = 0
            else:
                check_passphrase(new)
                mode = 1
            hello = None
            if mode == 1 and self._hdr.mode == 1:
                record = self._slots(self._hdr).get("hello")
                if record is not None and record["mode"] == "session":
                    kept = dict(record)  # Holds no K: it stays as it is.
                    hello = lambda _key: kept  # noqa: E731
            # Mode 0, or a Wallet only now getting a passphrase: wallet.slots ends up empty.
            self._rotate(mode, new, typed=current, hello=hello)
            self._phrase_at = None if new is None else self._clock.monotonic()
            # Windows Hello's quick unlock waits for the new passphrase typed at an unlock.
            self._forget_hold()

    # More ways to open the Wallet (1.2 chunk two), only for a Wallet with a master passphrase: a
    # recovery key (a slot in wallet.slots) and Windows Hello (a record there, and a held copy in
    # memory: see the module's text).

    def _slots_path(self) -> Path:
        from bot_shell.profiles import safe_path  # As _path: profiles reaches Windows-only modules.

        try:
            return safe_path(self.root, wallet_slots.FILE)
        except StateError:
            raise WalletError("The Wallet's folder can't be used.") from None

    def _slots(self, header: _Header) -> dict[str, dict[str, Any]]:
        """What wallet.slots holds for this Wallet file: nothing without a passphrase, nothing made
        for another file, nothing when the file is missing or damaged (the passphrase always works)."""
        if header.mode != 1:
            return {}
        try:
            return wallet_slots.read(self._slots_path(), header.file_id)
        except WalletError:
            return {}

    def _save_slots(self, file_id: bytes, slots: dict[str, dict[str, Any]]) -> None:
        try:
            wallet_slots.write(self._slots_path(), file_id, slots)
        except (OSError, StateError):
            raise WalletError(SAVE_FAILED) from None

    def _forget_slot(self, header: _Header, kind: str) -> bool:
        """Removes one entry (a damaged one too), leaving the others as they are on disk; True when
        it was there and is gone. A failed write keeps it."""
        if kind not in self._slots(header) and kind not in self._damaged(header):
            return False
        try:
            return self._put_slot(header.file_id, kind, None)
        except WalletError:
            return False

    def _put_slot(self, file_id: bytes, kind: str, entry: dict[str, Any] | None) -> bool:
        try:
            return wallet_slots.put(self._slots_path(), file_id, kind, entry)
        except (OSError, StateError):
            raise WalletError(SAVE_FAILED) from None

    def _damaged(self, header: _Header | None) -> set[str]:
        """Kinds saved in wallet.slots that can't be read as made here (fourth review): reported,
        never taken as "not set up". Nothing without a passphrase (there are no slots then)."""
        if header is None or header.mode != 1:
            return set()
        try:
            return wallet_slots.damaged(self._slots_path(), header.file_id)
        except (WalletError, OSError):
            return set()

    def _sign_in_row(self, field: str, outcome: str) -> None:
        """One Activity row about how the Wallet opens: no item, no site, never a value. A record
        only: a failure to write it never undoes what it records."""

        def change(draft: dict[str, Any]) -> None:
            draft["audit"].append(
                {
                    "at": int(self._clock.wall()),
                    "handle": "",
                    "field": field,
                    "site": "",
                    "outcome": outcome,
                }
            )

        try:
            self._commit(change)
        except WalletError:
            self._notify("change")  # The hold follows all the same (a key just made is masked).

    def _typed(self, passphrase: Any) -> _Header:
        """A change to how the Wallet opens: unlocked, with a master passphrase, and that passphrase
        typed in this very request (never a recent check, never Windows Hello). A wrong one counts
        toward the wait, as at unlock."""
        self._require()
        assert self._hdr is not None and self._key is not None
        if self._hdr.mode != 1:
            raise WalletError(SIGN_IN_NEEDS_PHRASE)
        if not isinstance(passphrase, str) or not passphrase:
            raise WalletPhraseNeeded(PHRASE_SIGN_IN)
        try:
            self._verify(passphrase)
        except WalletError as exc:
            if str(exc) == MSG_WRONG_UNLOCK:
                raise WalletError(PHRASE_WRONG_SIGN_IN) from None
            raise
        return self._hdr

    def hello_credential(self) -> str | None:
        """The name of this Wallet's Windows Hello credential when Hello is on for it, else None.
        Not a secret (it is in wallet.slots); the host uses it to tell Windows to forget the key."""
        with self._lock:
            header = self._hdr if self._unlocked else None
            if header is None:
                try:
                    header = _parse(self._read()) if self.exists() else None
                except WalletError:
                    header = None
            record = self._slots(header).get("hello") if header is not None else None
            return None if record is None else str(record["name"])

    def sign_in(self) -> dict[str, Any]:
        """When the recovery key and Windows Hello were set up (seconds), or None: for the page."""
        with self._lock:
            self._require()
            assert self._hdr is not None
            slots = self._slots(self._hdr)
            return {
                "recovery_made": slots.get("recovery", {}).get("made"),
                "hello_made": slots.get("hello", {}).get("made"),
            }

    def make_recovery_key(self, passphrase: Any, provider: Any = None) -> str:
        """A new recovery key, replacing any earlier one: its text, once. It needs the passphrase
        typed in this request. K changes with it (third review: replacing must revoke), so an old
        printed key, an old wallet.slots, or a signature once seen opens nothing. An "always" Windows
        Hello is kept by signing a new challenge (Windows asks once); if that is cancelled or fails,
        nothing changes. The key is never stored and no later call gives it again; until the lock it
        is masked like a password (register_values)."""
        with self._lock:
            header = self._typed(passphrase)
            session = self._session
            record = self._slots(header).get("hello")
        hello: Callable[[bytes], dict[str, Any]] | None = None
        if record is not None and record["mode"] == "always":
            if provider is None:
                raise WalletError(HELLO_FAILED)
            public = wallet_slots.public_bytes(record)
            challenge = secrets.token_bytes(CHALLENGE_BYTES)
            signature = self._hello_signature(provider, record, challenge)

            def hello(key: bytes) -> dict[str, Any]:
                return self._hello_entry(public, "always", challenge, signature, key)

        elif record is not None:
            kept = dict(record)  # "session": holds no K.

            def hello(key: bytes) -> dict[str, Any]:
                return kept

        with self._lock:
            self._require()
            if self._session is not session or self._hdr is None or self._key is None:
                raise WalletLocked(LOCKED)
            if self._hdr.file_id != header.file_id or self._slots(self._hdr).get("hello") != record:
                raise WalletError(HELLO_NONE if record is not None else SAVE_FAILED)
            text = wallet_slots.new_recovery_key()
            raw = wallet_slots.recovery_bytes(text)
            assert raw is not None
            self._rotate(
                1,
                passphrase,
                typed=passphrase,
                hello=hello,
                recovery=lambda key: self._new_recovery(raw, key, passphrase),
            )
            self._hold_ok = True  # The passphrase was typed for this.
            self._recovery_lost = False
            self._shown_keys.append(text)
            self._sign_in_row("recovery_key", "created")  # Its change event masks the key.
            return text

    def unlock_with_recovery(self, text: Any) -> None:
        """Opens the Wallet with its recovery key, in the recovering state: only reset_passphrase()
        and lock() work until a new passphrase is chosen. A wrong or malformed key gets one fixed
        text and counts toward the passphrase's wait."""
        with self._lock:
            self._expire()
            if self._unlocked:
                return
            header = _parse(self._read())
            if header.mode != 1:
                raise WalletError(SIGN_IN_NEEDS_PHRASE)
            slot = self._slots(header).get("recovery")
            if slot is None:
                raise WalletError(RECOVERY_NONE)
            self._check_backoff()
            raw = wallet_slots.recovery_bytes(text)
            if raw is None:
                self._failed()
                raise WalletError(RECOVERY_WRONG)
            try:
                key = wallet_slots.open_recovery(slot, raw, header.file_id, self._unprotect)
            except wallet_slots.Wrong:
                self._failed()
                raise WalletError(RECOVERY_WRONG) from None
            except wallet_slots.Unusable:
                raise WalletError(RECOVERY_UNUSABLE) from None
            try:
                doc = self._open_body(key, header)  # Also proves the key is this Wallet's own.
            except WalletError:
                # A slot left from before K changed (its second write never landed): stale.
                raise WalletError(RECOVERY_UNUSABLE) from None
            self._failures = 0
            self._forget_hold()
            self._install(key, header, doc, recovering=True)

    def reset_passphrase(self, new: Any, provider: Any = None) -> None:
        """After a recovery unlock: the new master passphrase, without the old one. Everything
        rotates in one write: a new K and a new file id, the body sealed again under them, the new
        header with it. So the used recovery key, an old copy of wallet.slots and an old header
        (with the old passphrase) put back beside this new file open nothing. (Putting back the old
        wallet.enc AND the old wallet.slots together is putting back the old Wallet: that opens as
        it did, which no file format can prevent.) wallet.slots is then deleted (already dead) and
        Windows is asked to forget this Wallet's Hello key: Hello is off until turned on again."""
        with self._lock:
            if self._expire():
                raise WalletLocked(IDLE_LOCKED)
            if not self._unlocked:
                raise WalletLocked(LOCKED)
            if not self._recovering:
                raise WalletError(NOT_RECOVERING)
            assert self._hdr is not None and self._key is not None and self._doc is not None
            self._touched = self._clock.monotonic()
            check_passphrase(new)
            old = self._hdr
            hello = self._slots(old).get("hello")
            key = secrets.token_bytes(32)
            file_id = secrets.token_bytes(16)
            header = self._make_header(1, new, file_id, key)
            body = _seal(key, _body_aad(1, file_id), self._doc)
            self._write(header.prefix + body)  # The one write: until it lands, nothing changed.
            self._key[:] = bytes(len(self._key))
            self._key = bytearray(key)
            self._hdr = replace(header, body=body)
            self._recovering = False
            self._forget_hold()
            self._phrase_at = self._typed_at = self._clock.monotonic()
            self._hold_ok = True
            with contextlib.suppress(OSError, WalletError):
                self._slots_path().unlink(missing_ok=True)  # Bound to the old file id: dead.
            self._notify("change")  # The values are held for masking again.
            self._sign_in_row("recovery_key", "used")
        if hello is not None and provider is not None:
            with contextlib.suppress(Exception):  # Best effort: its record is gone with the file.
                provider.forget(hello["name"])

    # Windows Hello, in two modes (the owner, 2026-11-12). "always" (the default): a signature by this
    # Wallet's Hello key over the entry's stored challenge, checked against its public key, opens the
    # wrapped copy of K in wallet.slots, at any time. "session" ("Ask for my passphrase when Foldmate
    # starts"): nothing on disk opens the Wallet; a held copy made at an idle lock after the passphrase
    # was typed is released by a signature over a fresh challenge. In both, every signature is checked
    # against the public key first, a failed check counts, and after HELLO_FAILURES in a row Hello is
    # refused until the passphrase is typed (the entry stays: a planted file can't burn it).

    @staticmethod
    def _hello_call(call: Callable[[], Any]) -> Any:
        """A Windows Hello provider's call (wallet_hello). Its fixed texts become the Wallet's; a
        cancelled prompt is marked so (it is never counted as a failure)."""
        from bot_shell import wallet_hello  # Here: wallet.py itself never starts a process.

        try:
            return call()
        except WalletError:
            raise
        except wallet_hello.HelloError as exc:
            error = WalletError(str(exc))
            error.cancelled = exc.cancelled  # type: ignore[attr-defined]
            raise error from None
        except Exception:
            raise WalletError(HELLO_FAILED) from None

    @staticmethod
    def _public_key(der: Any) -> Any:
        """The Hello key's public half, when it is one the Wallet accepts: RSA of at least
        MIN_RSA_BITS. Anything else raises WalletError(HELLO_KEY_KIND)."""
        try:
            public = serialization.load_der_public_key(bytes(der))
        except (TypeError, ValueError):
            raise WalletError(HELLO_KEY_KIND) from None
        if not isinstance(public, rsa.RSAPublicKey) or public.key_size < MIN_RSA_BITS:
            raise WalletError(HELLO_KEY_KIND)
        return public

    @classmethod
    def _signed(cls, public_der: bytes, challenge: bytes, signature: Any) -> bool:
        """Whether ``signature`` is that key's over ``challenge``, as RSA PKCS#1 v1.5 with SHA-256:
        the one scheme that gives the same signature for the same challenge every time."""
        if not isinstance(signature, bytes | bytearray) or not 64 <= len(signature) <= 1024:
            return False
        try:
            public = cls._public_key(public_der)
            public.verify(bytes(signature), challenge, padding.PKCS1v15(), hashes.SHA256())
        except (WalletError, InvalidSignature, TypeError, ValueError):
            return False
        return True

    def _slots_now(self) -> tuple[_Header | None, dict[str, dict[str, Any]]]:
        """The Wallet's header and wallet.slots' entries as they are now, open or locked."""
        header = self._hdr if self._unlocked else None
        if header is None:
            try:
                header = _parse(self._read())
            except WalletError:
                return None, {}
        return header, self._slots(header)

    def _strikes(self, record: dict[str, Any] | None) -> int:
        """Failed Hello checks in a row: the higher of this process's count and the one kept in the
        entry (second review: a restart must not clear the pause; a lower count on disk never lowers
        it)."""
        on_disk = record.get("strikes", 0) if record is not None else 0
        return max(self._hello_failures, on_disk if type(on_disk) is int else 0)

    def _hello_blocked(self, record: dict[str, Any] | None = None) -> bool:
        if record is None:
            record = self._slots_now()[1].get("hello")
        return self._strikes(record) >= HELLO_FAILURES

    def _set_strikes(self, count: int) -> None:
        """Keeps the count in this process and in the hello entry. Writing it is best effort: a failed
        write never lowers the count kept here."""
        header, slots = self._slots_now()
        record = slots.get("hello")
        self._hello_failures = count
        if header is None or record is None or record.get("strikes", 0) == count:
            return
        if count:
            entry = record | {"strikes": count}
        else:
            entry = {key: value for key, value in record.items() if key != "strikes"}
        with contextlib.suppress(WalletError):
            self._put_slot(header.file_id, "hello", entry)

    def _clear_strikes(self) -> None:
        """The passphrase typed, or a Hello check passed: the count starts again."""
        self._set_strikes(0)

    def _hello_failed(self) -> None:
        """A Windows Hello check that failed (a wrong signature, a slot it doesn't open, a provider
        error). After HELLO_FAILURES in a row Hello is refused until the passphrase is typed, and a
        held copy goes. The count is kept in the entry too; the entry itself stays."""
        with self._lock:
            count = self._strikes(self._slots_now()[1].get("hello")) + 1
            self._set_strikes(count)
            if count >= HELLO_FAILURES:
                self._forget_hold()

    def _hello_signature(self, provider: Any, record: dict[str, Any], challenge: bytes) -> bytes:
        """Windows Hello's signature over ``challenge`` (Windows asks the person), checked against
        the entry's public key before anything else. A failure counts; a cancel doesn't."""
        try:
            public = wallet_slots.public_bytes(record)
        except wallet_slots.Unusable:
            raise WalletError(HELLO_NONE) from None
        try:
            signature = self._hello_call(lambda: provider.sign(record["name"], challenge))
        except WalletError as exc:
            if not getattr(exc, "cancelled", False):
                self._hello_failed()
            raise
        if not self._signed(public, challenge, signature):
            self._hello_failed()
            raise WalletError(HELLO_WRONG)
        return bytes(signature)

    def _hello_entry(
        self,
        public: bytes,
        mode: str,
        challenge: bytes | None,
        signature: bytes | None,
        key: bytes,
    ) -> dict[str, Any]:
        """A new hello entry for the open Wallet in ``mode``; for "always", ``key`` (K) wrapped under
        the signature, bound to the public key, the challenge and the name. Lock held."""
        assert self._hdr is not None
        file_id = self._hdr.file_id
        made = int(self._clock.wall())
        if mode == "session":
            return wallet_slots.hello_record(public, file_id, made, mode="session")
        assert challenge is not None and signature is not None
        bind = wallet_slots.hello_binding(public, challenge, wallet_slots.hello_name(file_id))
        slot = wallet_slots.wrap("hello", signature, file_id, key, self._protect_bytes, bind)
        return wallet_slots.hello_record(
            public, file_id, made, mode="always", challenge=challenge, slot=slot
        )

    def _vouch_key(self, passphrase: str, salt: bytes) -> bytes:
        """The key the passphrase vouches for the recovery public key with: scrypt, as the KEK."""
        return _derive(passphrase, salt)

    def _recovery_trusted(self, slot: dict[str, Any], passphrase: str, file_id: bytes, key: bytes) -> bool:
        """Whether this recovery slot holds today's K (its check) and the passphrase vouches for its
        public key with today's K (third and fourth reviews): only then is a new K ever sealed to it.
        A vouch Windows can't unprotect (another account or PC) is no vouch."""
        if not wallet_slots.sealed_for(slot, key, file_id):
            return False
        try:
            salt = wallet_slots.vouch_salt(slot)
        except wallet_slots.Unusable:
            return False
        return wallet_slots.vouched(slot, self._vouch_key(passphrase, salt), file_id, key, self._unprotect)

    def _new_recovery(self, raw: bytes, key: bytes, passphrase: str) -> dict[str, Any]:
        """A new recovery slot for the open Wallet: K sealed to its own key, vouched for by the
        passphrase. Lock held."""
        assert self._hdr is not None
        salt = secrets.token_bytes(16)
        slot = wallet_slots.recovery_slot(
            raw, self._hdr.file_id, key, self._protect_bytes, self._vouch_key(passphrase, salt), salt
        )
        slot["made"] = int(self._clock.wall())
        return slot

    def _rotate(
        self,
        mode: int,
        passphrase: str | None,
        *,
        typed: str | None,
        hello: Callable[[bytes], dict[str, Any]] | None = None,
        recovery: Callable[[bytes], dict[str, Any]] | None = None,
    ) -> None:
        """A new K for the open Wallet (second review): the header under ``passphrase`` (or this
        Windows account alone in mode 0) and the body sealed again, in ONE write of wallet.enc; then
        wallet.slots. ``typed`` is the passphrase typed in this request, as it stood before (the
        current one). The recovery slot: ``recovery(new K)`` when given; else the existing one, sealed
        again to the new K, but only when it holds today's K and ``typed`` vouches for its public key
        with today's K (third and fourth reviews), and then vouched for again with the new K (and the
        new passphrase, if it changes); else it is dropped (flagged for the page). In
        mode 0 there is none: a same-user program already has everything there. ``hello(new K)`` is
        the hello entry, or none. Until the first write lands nothing changed. Once it has, only the
        new K opens the Wallet, so an older wallet.slots, and anything that once opened it (a
        signature seen once, an old recovery key), opens nothing, even if the second write fails:
        then the passphrase still opens it, and the recovery key and Windows Hello need setting up
        again. Lock held."""
        assert self._hdr is not None and self._key is not None and self._doc is not None
        file_id = self._hdr.file_id
        slots = self._slots(self._hdr)
        new_key = secrets.token_bytes(32)
        header = self._make_header(mode, passphrase, file_id, new_key)
        body = _seal(new_key, _body_aad(mode, file_id), self._doc)
        entries: dict[str, dict[str, Any]] = {}
        if mode == 1:
            assert isinstance(passphrase, str)
            if recovery is not None:
                entries["recovery"] = recovery(new_key)
            elif "recovery" in slots:
                slot = slots["recovery"]
                if isinstance(typed, str) and self._recovery_trusted(slot, typed, file_id, bytes(self._key)):
                    salt = secrets.token_bytes(16)
                    entries["recovery"] = wallet_slots.reseal_recovery(
                        slot, new_key, file_id, self._protect_bytes, self._vouch_key(passphrase, salt), salt
                    )
                else:
                    self._recovery_lost = True  # Planted, put back, or not vouched for: never sealed to.
            elif "recovery" in self._damaged(self._hdr):
                self._recovery_lost = True
            if hello is not None:
                entries["hello"] = hello(new_key)
        self._write(header.prefix + body)  # The one write that counts.
        self._key[:] = bytes(len(self._key))
        self._key = bytearray(new_key)
        self._hdr = replace(header, body=body)
        self._forget_hold()
        try:
            self._save_slots(file_id, entries)
        except WalletError:
            with contextlib.suppress(OSError, WalletError):
                self._slots_path().unlink(missing_ok=True)  # Stale either way: K is new.

    def _check_recovery(self, passphrase: str) -> None:
        """After a passphrase unlock (third review): a recovery slot that doesn't hold today's K (a
        change whose second write never landed) or whose public key the passphrase doesn't vouch for
        is dropped, and the page says so once, instead of offering a key that can't work. Lock held."""
        assert self._hdr is not None and self._key is not None
        slot = self._slots(self._hdr).get("recovery")
        if slot is None and "recovery" not in self._damaged(self._hdr):
            return
        if slot is not None and self._recovery_trusted(slot, passphrase, self._hdr.file_id, bytes(self._key)):
            return
        if self._forget_slot(self._hdr, "recovery"):
            self._recovery_lost = True

    def enable_hello(self, provider: Any, passphrase: Any, mode: str = "always") -> None:
        """Turns Windows Hello on: the passphrase typed in this request, then Windows makes this
        Wallet's key (its own credential name) and signs a new random challenge once. That signature
        is checked against the key (RSA of 2048 bits or more, PKCS#1 v1.5 SHA-256) before anything is
        written: so "always" knows the signature will be the same next time, with one prompt. A
        cancel leaves things as they were. Any other failure (a timeout included) may come after
        Windows replaced the key, so an earlier entry is removed, Windows is asked to forget the key,
        and the answer says to turn Hello on again. The Wallet's lock is not held while Windows asks."""
        if mode not in HELLO_MODES:
            raise WalletError("Choose how Windows Hello works.")
        with self._lock:
            header = self._typed(passphrase)
            session = self._session
            name = wallet_slots.hello_name(header.file_id)
            before = self._slots(header).get("hello")

        def undo(message: str) -> WalletError:
            # Windows' key under this name may now be a new one: an earlier entry no longer works.
            with contextlib.suppress(Exception):
                provider.forget(name)
            with self._lock:
                if before is not None and self._hdr is not None:
                    self._forget_slot(self._hdr, "hello")
                    self._forget_hold()
            return WalletError(HELLO_AGAIN if before is not None else message)

        try:
            public = self._hello_call(lambda: provider.enroll(name))
        except WalletError as exc:
            if getattr(exc, "cancelled", False):
                raise  # Windows made nothing: things stay as they were.
            raise undo(str(exc)) from None
        try:
            self._public_key(public)
            public = bytes(public)
            wallet_slots.hello_record(public, header.file_id, 0, mode="session")
        except (WalletError, TypeError, ValueError):
            raise undo(HELLO_KEY_KIND) from None
        challenge = secrets.token_bytes(CHALLENGE_BYTES)
        try:
            signature = self._hello_call(lambda: provider.sign(name, challenge))
        except WalletError as exc:
            raise undo(str(exc)) from None
        if not self._signed(public, challenge, signature):
            raise undo(HELLO_SCHEME)
        with self._lock:
            self._require()
            if self._session is not session or self._hdr is None or self._key is None:
                raise WalletLocked(LOCKED)
            if self._hdr.mode != 1 or self._hdr.file_id != header.file_id:
                raise WalletError(SIGN_IN_NEEDS_PHRASE)
            # Third review: K changes here too, so an earlier wallet.slots (an earlier Hello entry, or a
            # recovery key since replaced) and a signature once seen open nothing.
            try:
                self._rotate(
                    1,
                    passphrase,
                    typed=passphrase,
                    hello=lambda key: self._hello_entry(public, mode, challenge, bytes(signature), key),
                )
            except ValueError:
                raise undo(HELLO_SCHEME) from None
            self._hold_ok = True  # The passphrase was typed for this.
            self._hello_failures = 0
            self._sign_in_row("windows_hello", "turned_on")

    def set_hello_mode(self, provider: Any, passphrase: Any, mode: str) -> None:
        """Switches Windows Hello between "always" and "session" ("Ask for my passphrase when
        Foldmate starts"), for the passphrase typed in this request. Either way K changes (_rotate),
        so an older wallet.slots opens nothing. To "always" a new random challenge is signed once
        (Windows asks) and checked, and the new K is wrapped under it."""
        if mode not in HELLO_MODES:
            raise WalletError("Choose how Windows Hello works.")
        with self._lock:
            header = self._typed(passphrase)
            record = self._slots(header).get("hello")
            if record is None:
                raise WalletError(HELLO_NONE)
            if record["mode"] == mode:
                return
            session = self._session
            public = wallet_slots.public_bytes(record)
            if mode == "session":
                self._rotate(
                    1,
                    passphrase,
                    typed=passphrase,
                    hello=lambda key: self._hello_entry(public, "session", None, None, key),
                )
                self._hold_ok = True
                return
        challenge = secrets.token_bytes(CHALLENGE_BYTES)
        signature = self._hello_signature(provider, record, challenge)
        with self._lock:
            self._require()
            if self._session is not session or self._hdr is None:
                raise WalletLocked(LOCKED)
            if self._slots(self._hdr).get("hello") != record:
                raise WalletError(HELLO_NONE)
            self._rotate(
                1,
                passphrase,
                typed=passphrase,
                hello=lambda key: self._hello_entry(public, "always", challenge, signature, key),
            )
            self._hold_ok = True

    def disable_hello(self, provider: Any, passphrase: Any = None) -> None:
        """Turns Windows Hello off, then Windows is asked to remove this Wallet's key (a failure there
        still leaves Hello off). Whatever mode the file records (third review: a K-holder can rewrite
        it), the passphrase must be typed in this request and K changes (_rotate), so an older
        wallet.slots and any signature once seen open nothing."""
        with self._lock:
            self._require()
            assert self._hdr is not None
            record = self._slots(self._hdr).get("hello")
            # Fourth review: a damaged entry turns off the same way (it may still hold K).
            there = record is not None or "hello" in self._damaged(self._hdr)
            name = wallet_slots.hello_name(self._hdr.file_id)
            if there:
                self._typed(passphrase)
                self._rotate(1, passphrase, typed=passphrase)
            self._forget_hold()
            self._hello_failures = 0
        if not there:
            return
        with contextlib.suppress(Exception):  # The entry is gone: the key alone opens nothing.
            provider.forget(name)
        with self._lock:
            if self._unlocked and not self._recovering:
                self._sign_in_row("windows_hello", "turned_off")

    def unlock_with_hello(self, provider: Any) -> None:
        """Opens the Wallet with Windows Hello. "always": the entry's challenge is signed, the
        signature checked against its public key, then the wrapped K opened with it (bound to key,
        challenge and name). "session": only while a held copy exists; a fresh challenge is signed
        and checked, then the held copy is unprotected. Either way it is not the passphrase: Copy
        password and the like ask again, the passphrase's failure count stays as it is, a failed
        check counts toward HELLO_FAILURES, and a cancel neither counts nor unlocks."""
        with self._lock:
            self._expire()
            if self._unlocked:
                return
            header = _parse(self._read())
            if header.mode != 1:
                raise WalletError(SIGN_IN_NEEDS_PHRASE)
            record = self._slots(header).get("hello")
            if record is None:
                self._forget_hold()
                raise WalletError(HELLO_NONE)
            if self._hello_blocked(record):
                raise WalletError(HELLO_BLOCKED)
            if record["mode"] == "always":
                challenge = wallet_slots.challenge_bytes(record)
            elif self._held_usable(header):
                challenge = secrets.token_bytes(CHALLENGE_BYTES)
            else:
                raise WalletError(HELLO_NOT_READY)
        signature = bytearray(self._hello_signature(provider, record, challenge))
        try:
            with self._lock:
                self._expire()
                if self._unlocked:
                    return
                header = _parse(self._read())
                if self._slots(header).get("hello") != record or self._hello_blocked(record):
                    raise WalletError(HELLO_NOT_READY)
                if record["mode"] == "always":
                    key = bytearray(self._open_hello_slot(header, record, challenge, bytes(signature)))
                else:
                    key = bytearray(self._open_held(header))
                try:
                    doc = self._open_body(bytes(key), header)
                except WalletError:
                    self._hello_failed()
                    self._forget_hold()
                    raise
                self._clear_strikes()
                self._install(bytes(key), header, doc)  # Its _drop() ends any held copy.
                key[:] = bytes(len(key))
        finally:
            signature[:] = bytes(len(signature))

    def _open_hello_slot(
        self, header: _Header, record: dict[str, Any], challenge: bytes, signature: bytes
    ) -> bytes:
        """K from an "always" entry, for a signature already checked against its key. A slot that the
        signature doesn't open (planted, or swapped parts) is a failed check; the entry stays."""
        bind = wallet_slots.hello_binding(wallet_slots.public_bytes(record), challenge, record["name"])
        try:
            return wallet_slots.unwrap(
                "hello", record, signature, header.file_id, self._unprotect, bind
            )
        except (wallet_slots.Wrong, wallet_slots.Unusable):
            self._hello_failed()
            raise WalletError(HELLO_WRONG) from None

    def _open_held(self, header: _Header) -> bytes:
        """K from the held copy of a "session" entry (CryptUnprotectMemory, this process only)."""
        if not self._held_usable(header):
            raise WalletError(HELLO_NOT_READY)
        assert self._held is not None
        try:
            return self._memory_unprotect(self._held)
        except Exception:
            self._forget_hold()
            raise WalletError(HELLO_NOT_READY) from None

    def confirm_with_hello(self, provider: Any) -> None:
        """"Use Windows Hello instead" where Copy password, Copy code or Show code ask for the
        passphrase again: a checked signature over a fresh challenge opens the PHRASE_WINDOW. Nothing
        else reads that window, and it never counts as the passphrase typed (_typed)."""
        with self._lock:
            self._require()
            assert self._hdr is not None
            if self._hdr.mode != 1:
                raise WalletError(NO_PHRASE)
            record = self._slots(self._hdr).get("hello")
            if record is None:
                raise WalletError(HELLO_NONE)
            if self._hello_blocked(record):
                raise WalletError(HELLO_BLOCKED)
            session = self._session
        self._hello_signature(provider, record, secrets.token_bytes(CHALLENGE_BYTES))
        with self._lock:
            self._require()
            if self._session is not session:
                raise WalletLocked(LOCKED)
            self._clear_strikes()
            self._phrase_at = self._clock.monotonic()

    # Items.

    def _tidy(self) -> None:
        now = self._clock.wall()
        assert self._doc is not None
        stale = any(item["deleted_at"] <= now - DELETED_DAYS * DAY for item in self._doc["deleted"])
        old_spend = any(row["at"] <= now - SPEND_DAYS * DAY for row in self._doc["spend"])
        if stale or old_spend:
            self._commit(lambda draft: None)

    def _prune(self, draft: dict[str, Any]) -> None:
        now = self._clock.wall()
        draft["deleted"] = [
            item for item in draft["deleted"] if item["deleted_at"] > now - DELETED_DAYS * DAY
        ]
        draft["spend"] = [row for row in draft["spend"] if row["at"] > now - SPEND_DAYS * DAY][
            -SPEND_LIMIT:
        ]
        del draft["audit"][:-AUDIT_LIMIT]

    def _commit(self, change: Callable[[dict[str, Any]], Any]) -> Any:
        """Applies one change to a copy, prunes it, writes the whole file, then adopts it. A failed
        write or a refused change leaves the saved file and the open state as they were."""
        with self._lock:
            self._require()
            assert self._hdr is not None and self._doc is not None and self._key is not None
            draft = copy.deepcopy(self._doc)
            result = change(draft)
            self._prune(draft)
            body = _seal(bytes(self._key), _body_aad(self._hdr.mode, self._hdr.file_id), draft)
            self._write(self._hdr.prefix + body)
            self._doc = draft
            self._hdr = replace(self._hdr, body=body)
            self._notify("change")
            return result

    def _entry(self, item: dict[str, Any], redactor: Redactor, *, page: bool = False) -> dict[str, Any]:
        label = redactor.mask(item["label"])
        shown = card_shown(item["number"]) if item["kind"] == "card" else label
        entry = {
            "handle": item["handle"],
            "kind": item["kind"],
            "label": label,
            "shown": shown,
            "bound_sites": list(item["sites"]),
            "has_code": "totp" in item,
        }
        if page and item["kind"] == "card":
            # CARDEXPIRY (the owner, 2026-11-12): the person's own Wallet page shows when a card expires
            # ("MM/YY", as saved). Never in the tools' list: the model has no use for it.
            entry["expires"] = item["expiry"]
        if page and item["kind"] == "address":
            # 1.1.64 (C1164comp): which parts a contact holds ("name", "address", "phone", "email"), never their
            # values, so the person's own row says more than "No site". Never in the tools' list.
            parts = {"name": ("name",), "address": ("line1",), "phone": ("phone",), "email": ("email",)}
            entry["holds"] = [part for part, keys in parts.items() if any(item.get(key) for key in keys)]
        return entry

    def _redactor(self, items: list[dict[str, Any]]) -> Redactor:
        redactor = Redactor()
        self._register(items, redactor)
        return redactor

    @staticmethod
    def _register(items: list[dict[str, Any]], redactor: Redactor) -> int:
        count = 0
        for item in items:
            if item["kind"] == "login":
                # A common value ("password", "admin") is masked by its field only: matched in
                # text it would blank that word on every page (review 448, M1).
                if item.get("username"):
                    redactor.add("username", item["username"], text=_in_text(item["username"]))
                    count += 1
                redactor.add("password", item["password"], text=_in_text(item["password"]))
                count += 1
                if "totp" in item:  # The setup key: masked like a password, never its code.
                    redactor.add("totp", item["totp"]["secret"])
                    count += 1
            elif item["kind"] == "card":
                redactor.add("card", item["number"])
                count += 1
        return count

    def list_items(self, *, all_items: bool = False) -> list[dict[str, Any]]:
        """Up to 50 masked entries for tools; the settings page can request every saved item.
        Never a username, a password or a card number."""
        with self._lock:
            self._require()
            self._tidy()
            assert self._doc is not None
            everything = self._doc["items"] + self._doc["deleted"]
            redactor = self._redactor(everything)
            # Insertion order: items are only appended, so the list never reshuffles.
            limit = MAX_ITEMS if all_items else LIST_LIMIT
            return [
                self._entry(item, redactor, page=all_items) for item in self._doc["items"][:limit]
            ]

    def deleted(self) -> list[dict[str, Any]]:
        """Recently deleted items (kept for DELETED_DAYS days), with when they are purged."""
        with self._lock:
            self._require()
            self._tidy()
            assert self._doc is not None
            redactor = self._redactor(self._doc["items"] + self._doc["deleted"])
            rows = []
            for item in self._doc["deleted"]:
                row = self._entry(item, redactor)
                row["deleted_at"] = item["deleted_at"]
                row["purge_at"] = item["deleted_at"] + DELETED_DAYS * DAY
                rows.append(row)
            return rows

    def health(self) -> dict[str, Any]:
        """The password check: each login's weak and reused flags, and the two counts. Flags only:
        no password, username or site comes back. Recently deleted logins are not counted."""
        with self._lock:
            self._require()
            assert self._doc is not None
            logins = [item for item in self._doc["items"] if item["kind"] == "login"]
            reused = _reused_handles(logins)
            rows = [
                {"handle": item["handle"], "weak": _weak(item), "reused": item["handle"] in reused}
                for item in logins
            ]
            return {
                "logins": rows,
                "weak": sum(1 for row in rows if row["weak"]),
                "reused": sum(1 for row in rows if row["reused"]),
            }

    def add(self, kind: str, fields: dict[str, Any]) -> str:
        if kind not in KINDS:
            raise WalletError("That is not a kind of Wallet item.")

        def change(draft: dict[str, Any]) -> str:
            if requires_passphrase(kind) and self._hdr is not None and self._hdr.mode != 1:
                raise WalletError(MSG_PHRASE_FIRST)
            if len(draft["items"]) + len(draft["deleted"]) >= MAX_ITEMS:
                raise i18n.error(
                    WalletError, "wallet.items_full",
                    "The Wallet holds at most {n} items, including recently deleted ones.", n=MAX_ITEMS,
                )  # fmt: skip
            item = _new_item(kind, fields, int(self._clock.wall()))
            draft["items"].append(item)
            return item["handle"]

        return self._commit(change)

    def add_many(self, kind: str, rows: list[dict[str, Any]]) -> int:
        """Adds several items of one kind in one write (an import). Each row is checked as add()
        checks it. One refused row, or no room for every row, adds nothing."""
        if kind not in KINDS:
            raise WalletError("That is not a kind of Wallet item.")

        def change(draft: dict[str, Any]) -> int:
            if requires_passphrase(kind) and self._hdr is not None and self._hdr.mode != 1:
                raise WalletError(MSG_PHRASE_FIRST)
            if len(draft["items"]) + len(draft["deleted"]) + len(rows) > MAX_ITEMS:
                raise WalletError(FULL)
            now = int(self._clock.wall())
            for fields in rows:
                draft["items"].append(_new_item(kind, fields, now))
            return len(rows)

        return self._commit(change)

    def room(self) -> int:
        """How many more items fit. Recently deleted items count, as add() counts them."""
        with self._lock:
            self._require()
            assert self._doc is not None
            return MAX_ITEMS - len(self._doc["items"]) - len(self._doc["deleted"])

    def login_keys(self) -> set[tuple[str, str]]:
        """The (site, username) of every login held, for an import's duplicate check. It goes to the
        import module only; no route or page gets it."""
        with self._lock:
            self._require()
            assert self._doc is not None
            return {
                (site, item["username"])
                for item in self._doc["items"]
                if item["kind"] == "login"
                for site in item["sites"]
            }

    def update(self, handle: str, fields: dict[str, Any]) -> None:
        _check_handle(handle)
        # A blank two-factor key keeps the saved one, as the page's blank field does; null removes it.
        if isinstance(fields, dict) and fields.get("totp") == "":
            fields = {name: value for name, value in fields.items() if name != "totp"}

        def change(draft: dict[str, Any]) -> None:
            index = _index(draft["items"], handle)
            item = draft["items"][index]
            merged = item | _clean(item["kind"], fields)
            if merged.get("totp") is None:  # A null key removes the saved one.
                merged.pop("totp", None)
            _complete(merged)
            merged["updated"] = int(self._clock.wall())
            draft["items"][index] = merged

        self._commit(change)

    def delete(self, handle: str) -> None:
        """Moves an item to recently deleted. Nothing is removed from the file yet."""
        _check_handle(handle)

        def change(draft: dict[str, Any]) -> None:
            item = draft["items"].pop(_index(draft["items"], handle))
            item["deleted_at"] = int(self._clock.wall())
            draft["deleted"].append(item)

        self._commit(change)

    def restore(self, handle: str) -> None:
        _check_handle(handle)

        def change(draft: dict[str, Any]) -> None:
            item = draft["deleted"].pop(_index(draft["deleted"], handle))
            item.pop("deleted_at", None)
            draft["items"].append(item)

        self._commit(change)

    def purge(self, handle: str) -> None:
        """Removes a recently deleted item now, instead of at the end of its 30 days."""
        _check_handle(handle)

        def change(draft: dict[str, Any]) -> None:
            del draft["deleted"][_index(draft["deleted"], handle)]

        self._commit(change)

    def note_use(self, handle: str) -> None:
        """Called by the fill path after a fill succeeds: last used and the fill count."""
        _check_handle(handle)

        def change(draft: dict[str, Any]) -> None:
            item = _find(draft["items"], handle)
            item["last_used"] = int(self._clock.wall())
            item["fill_count"] += 1

        self._commit(change)

    def secret_for(self, handle: str, field: str, *, purpose: str) -> Secret:
        """The value of one field, for the host alone. The purpose is "fill" (typed into a field),
        "redact" (held for masking) or "copy" (put on the clipboard by the host: a login's username
        or password only, and a password only within PHRASE_WINDOW of a passphrase check). Card
        fills need the limits set first."""
        if purpose not in PURPOSES:
            raise WalletError("That is not a use the Wallet allows.")
        if field in REFUSED_FIELDS:
            raise WalletError(REFUSED_FIELDS[field])
        if field not in FIELDS:
            raise WalletError("That is not a Wallet field.")
        if purpose == "copy" and field not in COPY_FIELDS:
            raise WalletError(COPY_LOGIN_ONLY)
        if field == "totp_code" and purpose not in CODE_PURPOSES:
            raise WalletError("That is not a use the Wallet allows.")
        _check_handle(handle)
        with self._lock:
            self._require()
            assert self._doc is not None and self._session is not None
            item = _find(self._doc["items"], handle)
            kind, key = FIELDS[field]
            if item["kind"] != kind:
                raise WalletError("That field is not in this kind of item.")
            if purpose == "copy" and field in ("password", "totp_code"):
                if not self._phrase_recent():
                    raise WalletPhraseNeeded(
                        PHRASE_AGAIN_CODE if field == "totp_code" else PHRASE_AGAIN
                    )
            if field == "totp_code":
                # The code of this moment, from the key; a code is not a stored value.
                if "totp" not in item:
                    raise WalletError(NO_VALUE)
                code = wallet_totp.code_at(item["totp"], self._clock.wall())
                return Secret(code, self._session, purpose, handle, field)
            value = item.get(key)
            if not value:
                raise WalletError(NO_VALUE)
            if purpose == "fill" and kind == "card" and not self.limits_ready():
                raise WalletError("Set the per-purchase and monthly limits in Wallet first.")
            return Secret(value, self._session, purpose, handle, field)

    def totp_view(self, handle: str) -> dict[str, Any]:
        """The current two-factor code of a login and its seconds left, for the Wallet page's Show
        code. Never the key. The person's click refreshes the idle timer; the box reading the next
        code by itself doesn't (untouched). It asks what Copy code asks (review L6): the master
        passphrase typed within PHRASE_WINDOW, or the page gets the code "wallet_passphrase" and
        asks for it."""
        _check_handle(handle)
        with self._lock:
            self._require()
            assert self._doc is not None
            item = _find(self._doc["items"], handle)
            if item["kind"] != "login" or "totp" not in item:
                raise WalletError(NO_VALUE)
            if not self._phrase_recent():
                raise WalletPhraseNeeded(PHRASE_SHOW_CODE)
            return wallet_totp.view(item["totp"], self._clock.wall())

    def register_values(self, redactor: Redactor) -> int:
        """Holds every login and card value in a conversation's redactor. Returns how many."""
        with self._lock:
            self._require()
            assert self._doc is not None
            count = self._register(self._doc["items"] + self._doc["deleted"], redactor)
            for text in self._shown_keys:
                # A recovery key made in this unlock is masked like a password until the lock, as
                # shown (grouped by dashes), as one run of letters and grouped by spaces, in any case.
                plain = text.replace("-", "")
                for form in (text, plain, text.replace("-", " ")):
                    redactor.add("username", form)  # "username": matched whatever the case.
                count += 1
            return count

    def shown_of(self, handle: str) -> str:
        """What a live item shows on a card: a card's brand and last four digits, else its label.
        Never more of a card number than card_shown gives."""
        _check_handle(handle)
        with self._lock:
            self._require()
            assert self._doc is not None
            item = _find(self._doc["items"], handle)
            if item["kind"] == "card":
                return card_shown(item["number"])
            return str(item["label"])

    def logins_for(self, host: Any, limit: int = 5) -> list[dict[str, Any]]:
        """The live logins bound to exactly this host, oldest first, at most ``limit``: a handle and
        the masked label each, never a value. For the Alt+right-click menu (wallet_menu.py): only a
        fill counts as use, so this does not refresh the idle timer, and a Wallet past its idle
        time locks here as it would anywhere."""
        wanted = host_of(host)
        with self._lock:
            if self._expire():
                raise WalletLocked(IDLE_LOCKED)
            if not self._unlocked or self._doc is None:
                raise WalletLocked(LOCKED)
            if self._recovering:
                raise WalletRecovering(RECOVERING)
            redactor = self._redactor(self._doc["items"] + self._doc["deleted"])
            found = [
                {
                    "handle": item["handle"],
                    "label": redactor.mask(item["label"]),
                    "has_code": "totp" in item,
                }
                for item in self._doc["items"]
                if item["kind"] == "login" and wanted in item["sites"]
            ]
            return found[: max(0, int(limit))]

    def quick_logins(self) -> list[dict[str, Any]]:
        """Every live login, oldest first, for the quick-access popup (wallet_quick.py): a handle,
        the masked label (as list_items masks it), the bound hosts and whether a username is saved.
        Never a value. The person's own use, so it refreshes the idle timer as the sheet does."""
        with self._lock:
            self._require()
            self._tidy()
            assert self._doc is not None
            redactor = self._redactor(self._doc["items"] + self._doc["deleted"])
            return [
                {
                    "handle": item["handle"],
                    "label": redactor.mask(item["label"]),
                    "sites": list(item["sites"]),
                    "username": bool(item.get("username")),
                    "has_code": "totp" in item,
                }
                for item in self._doc["items"]
                if item["kind"] == "login"
            ]

    def target(self, handle: str) -> dict[str, Any]:
        """What a fill checks about one live item: its kind, its bound hosts and its label. Never a
        value. Unlike list_items, it reaches every item, not only the first 50."""
        _check_handle(handle)
        with self._lock:
            self._require()
            assert self._doc is not None
            item = _find(self._doc["items"], handle)
            return {"kind": item["kind"], "sites": list(item["sites"]), "label": item["label"]}

    # Audit log: what happened, never a value.

    def record(self, handle: str, field: str, site: str, outcome: str) -> None:
        """One audit row: the handle, the field kind, a valid host (or "") and an outcome code.
        Anything else, such as a value passed as a site, is refused and nothing is written."""
        _check_handle(handle)
        if field not in AUDIT_FIELDS:
            raise WalletError("That is not an audit field.")
        if outcome not in AUDIT_OUTCOMES:
            raise WalletError("That is not an audit outcome.")
        if not isinstance(site, str):
            raise _refuse("site")
        clean_site = "" if site == "" else host_of(site)

        def change(draft: dict[str, Any]) -> None:
            draft["audit"].append(
                {
                    "at": int(self._clock.wall()),
                    "handle": handle,
                    "field": field,
                    "site": clean_site,
                    "outcome": outcome,
                }
            )

        self._commit(change)

    def activity(self, limit: int = LIST_LIMIT) -> list[dict[str, Any]]:
        """The newest audit rows first, as the Wallet page shows them. No values in them."""
        with self._lock:
            self._require()
            assert self._doc is not None
            count = max(1, min(int(limit), AUDIT_LIMIT))
            rows = self._doc["audit"][-count:]
            return [
                {
                    "at": _iso(row["at"]),
                    "handle": row["handle"],
                    "field": row["field"],
                    "site": row["site"],
                    "outcome": row["outcome"],
                }
                for row in reversed(rows)
            ]

    # Settings and limits.

    def settings(self) -> dict[str, Any]:
        with self._lock:
            self._require()
            assert self._doc is not None
            return dict(self._doc["settings"])

    def limits_ready(self) -> bool:
        """Card fills need both a per-purchase and a monthly limit (design 1.3)."""
        with self._lock:
            settings = self.settings()
            return settings["per_purchase"] is not None and settings["monthly"] is not None

    def set_limits(
        self,
        *,
        currency: str,
        per_purchase: int | None,
        monthly: int | None,
        daily: Any = _KEEP,
    ) -> None:
        """Sets the limits. A day limit that is not given keeps the one the Wallet has."""
        _check_limits(currency, per_purchase, monthly, None if daily is _KEEP else daily)

        def change(draft: dict[str, Any]) -> None:
            if currency != draft["settings"]["currency"] and draft["spend"]:
                raise WalletError("The currency can't change once purchases are recorded.")
            kept = draft["settings"].get("daily") if daily is _KEEP else daily
            _check_limits(currency, per_purchase, monthly, kept)
            draft["settings"] |= {
                "currency": currency,
                "per_purchase": per_purchase,
                "daily": kept,
                "monthly": monthly,
            }

        self._commit(change)

    def set_idle(self, seconds: int) -> None:
        _check_idle(seconds)
        self._commit(lambda draft: draft["settings"].__setitem__("idle_seconds", seconds))

    def set_purchase_check(
        self, enabled: bool, *, passphrase: str | None = None, confirm: str | None = None
    ) -> None:
        """Turning the purchase check on needs nothing. Turning it off needs the passphrase and the
        typed confirmation (design 4.7)."""
        if type(enabled) is not bool:
            raise WalletError("Choose on or off.")
        with self._lock:
            self._require()
            if not enabled:
                if self._hdr is None or self._hdr.mode != 1:
                    raise WalletError("Turning purchase checks off needs the master passphrase.")
                if confirm != PURCHASE_OFF_CONFIRM:
                    raise i18n.error(
                        WalletError, "wallet.type_words_first", "Type {words} to turn purchase checks off.",
                        words=PURCHASE_OFF_CONFIRM,
                    )  # fmt: skip
                self._verify(passphrase)
            self._commit(lambda draft: draft["settings"].__setitem__("purchase_check", enabled))

    def set_full_access_no_ask(self, enabled: bool, *, passphrase: str | None = None) -> None:
        """The user's opt-out, "Allow purchases in Full access without asking" (off by default).
        Turning it on needs the master passphrase; turning it off needs nothing."""
        if type(enabled) is not bool:
            raise WalletError("Choose on or off.")
        with self._lock:
            self._require()
            if enabled:
                if self._hdr is None or self._hdr.mode != 1:
                    raise WalletError(
                        "Allowing purchases without asking needs the master passphrase."
                    )
                self._verify(passphrase)
            self._commit(lambda draft: draft["settings"].__setitem__("full_access_no_ask", enabled))

    # Spend ledger: approved purchases count toward the limits until released.

    def spend_add(self, host: str, minor: int) -> str:
        clean_host = host_of(host)
        if type(minor) is not int or not 1 <= minor <= MAX_MINOR:
            raise WalletError("A purchase amount is a whole number of minor units above zero.")
        spend_id = secrets.token_hex(16)

        def change(draft: dict[str, Any]) -> None:
            draft["spend"].append(
                {
                    "id": spend_id,
                    "at": int(self._clock.wall()),
                    "host": clean_host,
                    "minor": minor,
                    "state": "approved",
                }
            )

        self._commit(change)
        return spend_id

    def spend_release(self, spend_id: str) -> None:
        """Releases an approved spend whose press was never sent."""
        if not isinstance(spend_id, str) or not _HANDLE.fullmatch(spend_id):
            raise WalletError("No approved spend has that id.")

        def change(draft: dict[str, Any]) -> None:
            for row in draft["spend"]:
                if row["id"] == spend_id and row["state"] == "approved":
                    row["state"] = "released"
                    return
            raise WalletError("No approved spend has that id.")

        self._commit(change)

    def spent_between(self, start: float, end: float) -> int:
        with self._lock:
            self._require()
            assert self._doc is not None
            zero_decimal = self._doc["settings"]["currency"] in ZERO_DECIMALS
            return sum(
                _ledger_minor(row["minor"], zero_decimal)
                for row in self._doc["spend"]
                if row["state"] == "approved" and start <= row["at"] < end
            )
