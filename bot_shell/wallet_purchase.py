"""The Wallet's purchase guard (round 06, Wallet W5; design section 4) and save-box hygiene (W6;
design section 5).

A card fill arms its browser window (Guard.arm). In an armed window, a press that could buy is
gated: a click or press on any control, Enter or Space, or a typed newline. A press whose control
says it pays or buys is a purchase: its amount comes from the page (amounts_in, read_amount) or is
typed on the card, and the per-purchase, day and month limits are checked before any card. Nothing
here types, presses or reads a value; WalletTools does the page work and asks these rules.

Pure rules and state only: no Windows calls, no network, no logging. Every refusal text is fixed and
never repeats page text, an amount, a merchant or a card, so none of them can carry a value.
"""

from __future__ import annotations

import json
import re
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from bot_shell.store import StateError
from bot_shell.wallet_words import PAY_WORDS, SAVE_WORDS, mentions, normalized

ARM_SECONDS = 30 * 60  # An armed window stays armed this long after its card fill (design 4.1).
# Past ARM_SECONDS the card may still be in the form, so the arm is kept and a press on a pay
# control there stays guarded (Guard.held) until an approved purchase or the window is gone.
CARD_SECONDS = 5 * 60  # A purchase card unanswered this long expires: nothing is sent (4.6).
DENIAL_SECONDS = 10 * 60  # The same merchant and control can't ask again this long after a no.
NEAR_PX = 600  # An amount this close to the pressed control counts (manhattan, screen pixels).
MAX_ARMS = 64
MAX_OFFERS = 64
MAX_MINOR = 10**9  # Matches wallet.MAX_MINOR: hundredths of the unit, one currency per wallet.

# Currency symbols, and the ISO codes a page may print. Any other code is not an amount.
SYMBOLS = {
    "€": "EUR",
    "£": "GBP",
    "¥": "JPY",
    "₩": "KRW",
    "₹": "INR",
    "₽": "RUB",
    "₺": "TRY",
    "$": "USD",
}
# The letters before a "$" that name whose dollar, peso or real it is. A code does too ("CAD$42"). One or two others are
# a country no Wallet reads ("J$"); three others are a word the page set against the sign ("PAY$42.00").
DOLLAR_PREFIXES = {
    "US": "USD", "C": "CAD", "CA": "CAD", "CAN": "CAD", "A": "AUD", "AU": "AUD", "AUS": "AUD", "NZ": "NZD", "HK": "HKD",
    "S": "SGD", "SG": "SGD", "MX": "MXN", "MEX": "MXN", "R": "BRL", "NT": "TWD",
}  # fmt: skip
OTHER_DOLLARS = frozenset(
    {
        "ARS", "BBD", "BMD", "BND", "BSD", "BZD", "CLP", "COP", "CUP", "DOP", "FJD", "GYD", "JMD", "KYD", "LRD", "MOP",
        "NAD", "NIO", "SBD", "SRD", "TTD", "UYU", "XCD",
    }
)  # fmt: skip
# A bare sign several currencies share. One of these Wallets may take it as its own currency, only while the page names
# no other of them, and the person always sees that purchase's card (Offer.assumed). A USD Wallet's "$" is simply USD.
SHARED_SIGNS = {
    "$": frozenset({"USD", "CAD", "AUD", "NZD", "HKD", "SGD", "MXN", "TWD"}),
    "kr": frozenset({"SEK", "NOK", "DKK"}),
}
CODES = frozenset(
    {
        "USD", "EUR", "GBP", "JPY", "CHF", "CAD", "AUD", "NZD", "SEK", "NOK", "DKK", "PLN", "CZK",
        "HUF", "RUB", "INR", "KRW", "CNY", "BRL", "MXN", "ZAR", "TRY", "SGD", "HKD", "ILS", "AED",
        "SAR", "TWD", "THB", "PHP", "MYR", "IDR", "VND", "NGN",
    }
)  # fmt: skip
# Whole units only; stored in hundredths, like every currency.
ZERO_DECIMALS = frozenset({"JPY", "KRW", "VND", "IDR"})
# Labels that name the amount to pay (a page's total), in the ten UI languages and English.
TOTAL_WORDS: tuple[str, ...] = (
    "total",
    "gesamt",
    "gesamtbetrag",
    "summe",
    "zu zahlen",
    "total à payer",
    "montant total",
    "totale",
    "total a pagar",
    "importe total",
    "order total",
    "amount due",
    "to pay",
    "итого",
    "合計",
    "合计",
    "总计",
    "總計",
    "합계",
    "총액",
    "المجموع",
)
# Keys that submit a form or a purchase when pressed in an armed window.
SUBMIT_KEYS = frozenset({"enter", "return", "space", "kp_enter", "ctrl+enter", "alt+s"})

# Refusals: fixed texts. A refusal before a card or a press says nothing was pressed.
OVER_PER = "Over your per-purchase limit ({limit}). Nothing was pressed."
OVER_DAY = "This would pass your day limit ({limit}). Nothing was pressed."
OVER_MONTH = "This would pass your month limit ({limit}). Nothing was pressed."
DENIED_RECENTLY = (
    "The person said no to this purchase a moment ago. Nothing was pressed; once they write again, it can be asked again."
)
WAITING = "A purchase is already waiting for your answer. Nothing was pressed."
AMOUNT_UNKNOWN_OFF = (
    "Foldmate can't read the amount on this page, so it can't check your limits. Nothing was "
    "pressed. Turn purchase checks on to type the amount."
)
TYPE_AMOUNT = "Type the amount on the purchase card first. Nothing was pressed."
UNKNOWN_SITE = "Foldmate can't read this page's site. Nothing was pressed."
CHANGED = (
    "The page changed since this press was shown. Nothing was pressed; observe the screen again."
)
EXPIRED = "No answer in time. Nothing was bought, and nothing was pressed."
OWN_CARD = (
    "A press in a page where a card was filled needs its own approval. Nothing was pressed: ask "
    "for it as a separate step."
)
TYPED_BAD = "Type the amount as a number in your currency, such as 42.00. Nothing was saved."
NO_CARD_WAITING = "No purchase is waiting for an amount in this conversation."
UNTICK_REFUSED = (
    "A box that saves your details is ticked and couldn't be unticked. Nothing was submitted; "
    "untick it yourself."
)
SAVE_OFF = "That box saves your details, so Foldmate won't tick it. Nothing was clicked."
PRESS_LABEL = "Purchases within your limits"  # The chat's note for a purchase that asks no card.

_SIGN = r"(?<![A-Za-z])[A-Z]{1,3}\$|[€$£¥₩₹₽₺]|(?<![^\W\d_])[Kk][Rr]\b\.?"
# A space joins only a group of three digits, before any decimals: "1 234,50" is one number, "42.00 2 items" two.
_NUM = r"\d+(?:[ \u00a0\u202f'.,]\d{3}(?!\d))*(?:[.,]\d+)*"
# A code, a sign, the number, a sign, a code: any of them may be missing.
_AMOUNT = re.compile(
    rf"(?P<before>(?:(?P<pre>(?<![A-Za-z])[A-Z]{{3}})(?!\$)\s?)?(?:(?P<sign>{_SIGN})\s?)?)"
    rf"(?P<num>{_NUM})"
    rf"(?P<after>(?:\s?(?P<sign2>{_SIGN}))?(?:\s?(?P<post>[A-Z]{{3}})(?![A-Za-z]))?)"
)
# The number right behind an amount, and what is written after that one.
_NEXT = re.compile(
    rf"(?P<gap>\s?)(?P<num>{_NUM})(?:\s?(?P<sign2>{_SIGN}))?(?:\s?(?P<post>[A-Z]{{3}})(?![A-Za-z]))?"
)
_DECIMALS = re.compile(r".*[.,]\d{1,2}", re.S)
_NAMED = re.compile(r"(?<![A-Za-z])(?:(?P<prefix>[A-Z]{1,3})\$|(?P<code>[A-Z]{3})(?![A-Za-z]))")
_PLAIN = re.compile(r"\s*(?P<num>\d+(?:[ \u00a0\u202f'.,]\d+)*)\s*")


def _minor(number: str, currency: str) -> int | None:
    """A written number in minor units (hundredths of the unit, as the Wallet stores every amount).
    "1.234,56" and "1,234.56" are 123456; "1,234" is 123400 yen, which has no decimal part.
    A decimal part is one or two digits; thousands groups are three digits after the first, and for
    rupees also two (1,23,456)."""
    text = re.sub(r"[ \u00a0\u202f']", "", number)
    if not re.fullmatch(r"\d+(?:[.,]\d+)*", text):
        return None
    parts = re.split(r"[.,]", text)
    decimal = ""
    groups = parts
    if len(parts) > 1 and len(parts[-1]) <= 2:
        decimal, groups = parts[-1], parts[:-1]
    if len(groups) > 1 and (
        not 1 <= len(groups[0]) <= 3 or any(len(group) != 3 for group in groups[1:])
    ):
        sizes = [len(group) for group in groups]
        if currency != "INR" or sizes[0] > 2 or sizes[-1] != 3 or any(size != 2 for size in sizes[1:-1]):
            return None
    digits = "".join(groups)
    if currency in ZERO_DECIMALS:
        if decimal.strip("0"):
            return None
        minor = int(digits) * 100
    else:
        minor = int(digits) * 100 + int(decimal.ljust(2, "0") or "0")
    return minor if 1 <= minor <= MAX_MINOR else None


def _sign_currency(sign: str | None) -> str | None:
    """A sign's currency; the bare "$" and "kr" stay as they are, and an unknown dollar ("J$") is "?"."""
    if not sign:
        return None
    if sign == "$":
        return sign
    if sign.endswith("$"):
        letters = sign[:-1]
        if letters in CODES or letters in OTHER_DOLLARS:
            return letters
        return DOLLAR_PREFIXES.get(letters, "?" if len(letters) < 3 else "$")
    return SYMBOLS.get(sign, "kr")


def _currency_of(match: re.Match[str], *, after: bool) -> str | None:
    """The currency written with a number: a code wins over a sign ("$42.00 CAD" is Canadian), and
    two codes that differ name none."""
    names = [match.group("pre"), match.group("post") if after else None]
    codes = {name for name in names if name in CODES}
    if codes:
        return codes.pop() if len(codes) == 1 else "?"
    return _sign_currency(match.group("sign")) or (
        _sign_currency(match.group("sign2")) if after else None
    )


def _whose(match: re.Match[str]) -> tuple[bool, bool]:
    """Whether the sign or code after a number is that number's, and whether it is the next one's: "2 $42.00" is
    two of something for $42.00. Where the text doesn't tell, it is both, so there are two amounts and none is read."""
    behind = _NEXT.match(match.string, match.end()) if match.group("after") else None
    if behind is None:
        return True, False
    first, second = (bool(_DECIMALS.fullmatch(each.group("num"))) for each in (match, behind))
    if match.group("before"):  # "$10 $20" and "USD 10 USD 20"; but "$42.00 USD 3 items".
        own = match.group("sign") and not match.group("pre") and not match.group("sign2") and first and not second
        return bool(own), not own
    if any(match.group(kind) and behind.group(kind) for kind in ("sign2", "post")):
        return True, False  # "10 $ 20 $": each has its own behind it.
    apart, gap = match.group("after")[0].isspace(), bool(behind.group("gap"))
    if apart != gap:  # Written against one of the two: "2 $42.00", "42.00$ 2 items".
        return gap, apart
    return (first, second) if first != second else (True, True)  # "1 R$ 99,90", "42,00 € 2 items"; "499 kr 2 st".


def _amounts(text: Any) -> list[tuple[int, str]]:
    """Every amount with its currency; the bare signs several share stay "$" and "kr"."""
    found: list[tuple[int, str]] = []
    at = 0
    while isinstance(text, str) and (match := _AMOUNT.search(text, at)):
        mine, next_ones = _whose(match)
        at = match.end("num") if next_ones else match.end()
        currency = _currency_of(match, after=mine)
        if currency is None or currency == "?":
            continue
        minor = _minor(match.group("num"), currency)
        if minor is not None:
            found.append((minor, currency))
    return found


def amounts_in(text: Any) -> list[tuple[int, str]]:
    """Every amount in a text that carries a currency symbol or code: (minor units, currency).
    A number with no currency is not an amount. A bare "$" is USD here; "kr" names no currency."""
    return [(minor, SYMBOLS.get(code, code)) for minor, code in _amounts(text) if code != "kr"]


def typed_amount(text: Any, currency: str) -> int:
    """What the person typed on the card, in the wallet's currency, as minor units; or refused."""
    if not isinstance(text, str) or len(text) > 32:
        raise StateError(TYPED_BAD)
    match = _PLAIN.fullmatch(text)
    minor = _minor(match.group("num"), currency) if match else None
    if minor is None:
        raise StateError(TYPED_BAD)
    return minor


def format_minor(minor: int, currency: str) -> str:
    """An amount in minor units as a person reads it: "42.00 USD", "101 JPY" (10100 hundredths)."""
    whole, cents = divmod(minor, 100)
    if currency in ZERO_DECIMALS and cents == 0:
        return f"{whole} {currency}"
    return f"{whole}.{cents:02d} {currency}"


def is_pay_label(label: Any) -> bool:
    """Whether a control's name says it pays or buys (PAY_WORDS, ten languages and English)."""
    return isinstance(label, str) and mentions(PAY_WORDS, label)


def is_save_label(label: Any) -> bool:
    return isinstance(label, str) and mentions(SAVE_WORDS, label)


def submit_key(keys: Any) -> bool:
    """A key combination that submits (Enter, Space, Ctrl+Enter, Alt+S, ...)."""
    if not isinstance(keys, str):
        return False
    return re.sub(r"\s*\+\s*", "+", keys.strip().lower()) in SUBMIT_KEYS


def _centre(rect: Any) -> tuple[float, float] | None:
    if not isinstance(rect, list | tuple) or len(rect) != 4:
        return None
    return ((rect[0] + rect[2]) / 2, (rect[1] + rect[3]) / 2)


def _text_of(element: dict[str, Any]) -> str:
    return " ".join(str(element.get(key) or "") for key in ("name", "value"))


def _amount_of(element: dict[str, Any]) -> tuple[int, str] | None:
    """The one amount an element's text shows, or None (no amount, or more than one)."""
    found = _amounts(_text_of(element))
    return found[0] if len(found) == 1 else None


def _names_another(elements: list[Any], sharing: frozenset[str], currency: str) -> bool:
    """Whether the page names another currency of those sharing a sign ("USD", "US$" for a CAD Wallet)."""
    for element in elements:
        for match in _NAMED.finditer(_text_of(element)) if isinstance(element, dict) else ():
            name = match.group("code") or DOLLAR_PREFIXES.get(match.group("prefix"), match.group("prefix"))
            if name in sharing and name != currency:
                return True
    return False


def read_amount(
    elements: Iterable[dict[str, Any]], press_rect: Any, currency: str
) -> tuple[int, str] | None:
    """read_page_amount's amount and currency, without how the currency was read."""
    found = read_page_amount(elements, press_rect, currency)
    return None if found is None else found[:2]


def read_page_amount(
    elements: Iterable[dict[str, Any]], press_rect: Any, currency: str
) -> tuple[int, str, bool] | None:
    """The amount of a press, from the page's elements as read now. A labelled Total wins; else
    the amounts within NEAR_PX of the pressed control (all of them, when there is no rectangle).
    Two different amounts in the chosen group, none at all, or a currency other than the
    wallet's: no amount (None). The last part is True when the currency is assumed: the page shows
    only a sign several currencies share (SHARED_SIGNS)."""
    elements = list(elements)
    centre = _centre(press_rect)
    group: list[tuple[int, str, bool]] = []
    for element in elements:
        if not isinstance(element, dict):
            continue
        found = _amount_of(element)
        if found is None:
            continue
        own = _centre(element.get("rect"))
        near = (
            centre is None
            or own is None
            or abs(own[0] - centre[0]) + abs(own[1] - centre[1]) <= NEAR_PX
        )
        labelled = normalized(str(element.get("name") or "")) and mentions(
            TOTAL_WORDS, str(element.get("name") or "")
        )
        if labelled or near:
            group.append((found[0], found[1], bool(labelled)))
    totals = [item for item in group if item[2]]
    chosen = totals or group
    values = {(minor, code) for minor, code, _ in chosen}
    if len(values) != 1:
        return None
    minor, code = values.pop()
    sharing = SHARED_SIGNS.get(code)
    if sharing is None or (code == "$" and currency == "USD"):
        return (minor, currency, False) if SYMBOLS.get(code, code) == currency else None
    if currency not in sharing or _names_another(elements, sharing, currency):
        return None
    return (minor, currency, True)


def same_target(elements: Iterable[dict[str, Any]], role: Any, name: Any, rect: Any) -> dict | None:
    """The element of a fresh read that is the one the person was shown: the same role and name,
    and a rectangle within 4 pixels (the worker's own identity test)."""
    for element in elements:
        if not isinstance(element, dict) or element.get("role") != role:
            continue
        if element.get("name") != name or not isinstance(element.get("rect"), list):
            continue
        if (
            isinstance(rect, list)
            and len(rect) == 4
            and all(abs(a - b) <= 4 for a, b in zip(element["rect"], rect, strict=True))
        ):
            return element
    return None


def offer_key(thread: str, name: str, args: dict[str, Any]) -> tuple[str, str, str]:
    """What a press is, for its card and its run: the conversation, the tool and its arguments."""
    return (thread, name, json.dumps(args, sort_keys=True, default=str))


def limit_refusal(wallet: Any, minor: int, now: float) -> str | None:
    """The first limit the amount would pass (per purchase, then the local day and month of the
    approved spend, released spends not counted), as its refusal text; or None."""
    settings = wallet.settings()
    currency = settings["currency"]
    per, daily, monthly = settings["per_purchase"], settings.get("daily"), settings["monthly"]
    if per is not None and minor > per:
        return OVER_PER.format(limit=format_minor(per, currency))
    local = datetime.fromtimestamp(now)
    day_start = local.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    month_start = local.replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()
    if daily is not None and wallet.spent_between(day_start, now + 1) + minor > daily:
        return OVER_DAY.format(limit=format_minor(daily, currency))
    if monthly is not None and wallet.spent_between(month_start, now + 1) + minor > monthly:
        return OVER_MONTH.format(limit=format_minor(monthly, currency))
    return None


@dataclass
class Arm:
    """One browser window a card was filled in: its identity, its site, the item's handle, and the
    conversation whose fill armed it (the arm guards every conversation's presses there)."""

    thread: str
    hwnd: int
    pid: Any
    app: str
    host: str
    handle: str
    until: float


@dataclass
class Offer:
    """A press waiting for its card or its run: what was shown, and what the run must still match."""

    host: str
    control: str
    handle: str
    purchase: bool
    card: bool  # Whether a card asks before the press (False: the person's switches waive it).
    minor: int | None
    currency: str
    expires: float
    typed: int | None = None
    shown: dict[str, Any] = field(default_factory=dict)
    # The site the card was filled on, when the window showed another one (another tab) at the
    # press: the arm stays, and the press asks in every mode. Empty for a press on that site.
    armed_host: str = ""
    assumed: bool = False  # The page shows only a sign several currencies share (SHARED_SIGNS): always a card.


class _RealClock:
    def monotonic(self) -> float:
        return time.monotonic()

    def wall(self) -> float:
        return time.time()


class Guard:
    """The armed windows (one arm per window, whichever conversation filled it), the waiting
    presses and the denials, in memory. The money (spend rows) and the settings are the Wallet's;
    this holds only the state of a press."""

    def __init__(self, *, clock: Any = None) -> None:
        self.clock = clock if clock is not None else _RealClock()
        self._lock = threading.RLock()
        self.arms: dict[Any, Arm] = {}  # By window handle.
        self.offers: dict[tuple[str, str, str], Offer] = {}
        self.denials: dict[tuple[str, str], float] = {}

    def _now(self) -> float:
        return self.clock.monotonic()

    def arm(self, thread: str, window: dict[str, Any], host: str, handle: str) -> None:
        """Arms a window after its card fill succeeded. Filling again re-arms it for a full time.
        An arm past its time is kept (held): the card may still be in the form."""
        with self._lock:
            now = self._now()
            hwnd = window.get("hwnd")
            self.arms.pop(hwnd, None)  # Re-armed: it moves to the end (the newest is kept longest).
            self.arms[hwnd] = Arm(
                thread=thread,
                hwnd=window.get("hwnd"),
                pid=window.get("pid"),
                app=str(window.get("app") or ""),
                host=host,
                handle=handle,
                until=now + ARM_SECONDS,
            )
            if len(self.arms) > MAX_ARMS:
                self.arms.pop(next(iter(self.arms)))

    def held(self, window: dict[str, Any] | None) -> Arm | None:
        """The arm of this window, within its time or past it, for any conversation: the same
        window, process and program. A handle now used by another program is dropped (the window
        the card was filled in is gone)."""
        if not window:
            return None
        with self._lock:
            hwnd = window.get("hwnd")
            found = self.arms.get(hwnd)
            if found is None:
                return None
            if found.pid != window.get("pid") or found.app != str(window.get("app") or ""):
                self.arms.pop(hwnd, None)
                return None
            return found

    def live(self, arm: Arm) -> bool:
        """Whether an arm is within its time (every gated press asks), not past it (only a press
        on a pay control stays guarded)."""
        return arm.until > self._now()

    def armed(self, window: dict[str, Any] | None) -> Arm | None:
        """The arm of this window while it is within its time."""
        found = self.held(window)
        return found if found is not None and self.live(found) else None

    def disarm(self, hwnd: Any) -> None:
        """Ends a window's arm, whichever conversation filled it: after an approved purchase."""
        with self._lock:
            self.arms.pop(hwnd, None)

    def put(self, key: tuple[str, str, str], offer: Offer) -> None:
        with self._lock:
            now = self._now()
            self.offers = {k: v for k, v in self.offers.items() if v.expires > now}
            self.offers[key] = offer
            if len(self.offers) > MAX_OFFERS:
                self.offers.pop(next(iter(self.offers)))

    def offer(self, key: tuple[str, str, str]) -> Offer | None:
        with self._lock:
            found = self.offers.get(key)
        return found if found is not None and found.expires > self._now() else None

    def take(self, key: tuple[str, str, str]) -> Offer | None:
        """The offer of a press, removed: a run takes it once. Its expiry is the run's to report
        (press_begin), so an offer past its time comes back too, marked by its own expires."""
        with self._lock:
            return self.offers.pop(key, None)

    def waiting(self, thread: str) -> bool:
        """Whether a purchase card of this conversation still waits (one at a time)."""
        with self._lock:
            now = self._now()
            return any(
                key[0] == thread and value.purchase and value.card and value.expires > now
                for key, value in self.offers.items()
            )

    def deny(self, host: str, control: str) -> None:
        with self._lock:
            now = self._now()
            self.denials = {k: v for k, v in self.denials.items() if v > now}
            self.denials[(host, control)] = now + DENIAL_SECONDS

    def denied(self, host: str, control: str) -> bool:
        with self._lock:
            return self.denials.get((host, control), 0.0) > self._now()


def control_name(element: dict[str, Any] | None, key: str) -> str:
    """The pressed control's name as a card shows it: the page's own text, shortened; or the key."""
    name = str((element or {}).get("name") or "").strip() or key
    return " ".join(unicodedata.normalize("NFC", name).split())[:80]


def untick_targets(elements: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The check boxes of a fresh read whose names say they save details (SAVE_WORDS)."""
    return [
        element
        for element in elements
        if isinstance(element, dict)
        and element.get("role") == "CheckBox"
        and is_save_label(element.get("name"))
    ]


async def untick_boxes(
    elements: Iterable[dict[str, Any]],
    state: Callable[[dict[str, Any]], Any],
    untick: Callable[[dict[str, Any]], Any],
) -> list[str]:
    """Unticks each save box that is On, and reads it again (design section 5). ``state`` and
    ``untick`` are the worker's ops, answering "on", "off" or "mixed". A box that can't be read,
    or stays On, refuses the press (StateError, nothing submitted)."""
    done: list[str] = []
    for element in untick_targets(elements):
        found = await state(element)
        if found == "off":
            continue
        if found != "on":
            raise StateError(UNTICK_REFUSED)
        after = await untick(element)
        if after != "off":
            raise StateError(UNTICK_REFUSED)
        done.append(str(element.get("name")))
    return done
