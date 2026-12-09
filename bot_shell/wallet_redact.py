"""The one redactor for what the model, the screen and the logs can see (round 06, Wallet W1).

Every surface that could show a vault value passes through this module. A text is masked by exact
value (a password, a username, case-folded for usernames) or by digits (a card number, however it
is spaced or dashed). A field is masked by its key and a window by its handle; the host passes those
keys in. A value under 6 characters is never matched in text, since that would hit ordinary words:
it is masked by its field only, and so is a value the Wallet calls common (``add(..., text=False)``:
"password" or "admin" would blank those words on every page). A value over 120 characters is
matched in full only, never by a prefix: an observation cuts a value at 200 characters, so the
field mask is the defence there.

Masking stays fast with a full Wallet (review 448, H1): each held value is first looked for with
plain substring search, and only a value that is there is replaced, by its own pattern compiled
once and kept with the redactor. Python's shared pattern cache holds 512 patterns, so a re.sub per
value per call recompiled every pattern once a Wallet held more than that.

Pure functions and one object. No Windows calls, no network, no logging."""

from __future__ import annotations

import re
from collections.abc import Hashable

BULLET = "•"
SECRET_MASK = BULLET * 8
FIELD_MASK = "(filled from Wallet)"
MIN_TEXT = 6
KINDS = ("password", "username", "card", "totp")  # totp: a two-factor setup key, matched like a password.
_CARD = re.compile(r"[0-9]{13,19}")
_SEPARATED = r"[\s\-]*"


def digits(text: str) -> str:
    """The ASCII digits of a text, in order: the normalised form of a card number."""
    return "".join(ch for ch in text if "0" <= ch <= "9")


def luhn_valid(number: str) -> bool:
    if not _CARD.fullmatch(number):
        return False
    total = 0
    for position, ch in enumerate(reversed(number)):
        value = ord(ch) - 48
        if position % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def brand_of(number: str) -> str:
    """The card brand from its prefix (design section 1.1): anything else reads as "Card"."""
    number = digits(number)
    if number.startswith("4"):
        return "Visa"
    if "51" <= number[:2] <= "55":
        return "Mastercard"
    if len(number) >= 4 and "2221" <= number[:4] <= "2720":
        return "Mastercard"
    if number[:2] in ("34", "37"):
        return "Amex"
    # BRANDMARKS (2026-11-12): the other large networks, by their published prefixes, so their
    # cards read by name too ("Discover •••• 1117") instead of "Card". Still only a name and the
    # last four digits ever leave this module.
    if "3528" <= number[:4] <= "3589":
        return "JCB"
    if "300" <= number[:3] <= "305" or number[:4] == "3095" or number[:2] in ("36", "38", "39"):
        return "Diners"
    if (
        number[:4] == "6011"
        or number[:2] == "65"
        or "644" <= number[:3] <= "649"
        or (len(number) >= 6 and "622126" <= number[:6] <= "622925")
    ):
        return "Discover"
    if number[:2] == "62":
        return "UnionPay"
    return "Card"


def card_shown(number: str) -> str:
    """What a card looks like on a list or a card: brand and last four, never more."""
    number = digits(number)
    return f"{brand_of(number)} {BULLET * 4} {number[-4:]}"


def card_text_mask(number: str) -> str:
    """How a card number is masked inside text: bullets and the last four digits."""
    return f"{BULLET * 4} {digits(number)[-4:]}"


_CARD_RUN = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


def mask_cards(text: str) -> str:
    """The text with every Luhn-valid card number in any spacing masked as card_text_mask does,
    held or not: while the Wallet is locked, a card it filled may still be on screen
    (wallet_session.mask)."""
    return _CARD_RUN.sub(
        lambda found: card_text_mask(found.group())
        if luhn_valid(digits(found.group()))
        else found.group(),
        text,
    )


def card_like(text: str) -> bool:
    """True when a text holds a Luhn-valid card number in any spacing, held or not. A memory
    suggestion holding one is dropped (history.py)."""
    return any(luhn_valid(digits(found.group())) for found in _CARD_RUN.finditer(text))


# Characters re.IGNORECASE takes for an ASCII letter, beside its two cases: the dotted capital I
# and the dotless i, the long s, and the Kelvin sign.
_TO_ASCII = str.maketrans({"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"})


def _ascii_fold(value: str) -> str | None:
    """A case-folded value as it can appear in plain ASCII text, lowercased; None when it can't."""
    folded = value.translate(_TO_ASCII).lower()
    return folded if folded.isascii() else None


class Redactor:
    """The values, fields and windows one conversation must not show. Held in memory only."""

    def __init__(self) -> None:
        self._exact: list[tuple[str, str, bool]] = []  # (value, mask, case-folded)
        self._cards: list[tuple[str, str]] = []  # (digits, mask)
        self._exact_seen: set[tuple[str, str, bool]] = set()  # The same entries, for add()'s check.
        self._card_seen: set[tuple[str, str]] = set()
        self._fields: set[Hashable] = set()
        self._windows: set[int] = set()
        # Built on first use and kept until add() or clear(): the values longest first, each with
        # its lowercase and case-folded forms, and each value's or card's compiled pattern.
        self._ordered: list[tuple[str, str, bool, str | None]] | None = None
        self._patterns: dict[tuple[str, bool, bool], re.Pattern[str]] = {}

    def add(self, kind: str, value: str, *, text: bool = True) -> bool:
        """Hold one value. Returns True when it is matched in text, False when only its field
        mask can cover it (a value under MIN_TEXT characters, or ``text=False``: a common value)."""
        if kind not in KINDS or not isinstance(value, str):
            raise ValueError("Unknown Wallet value kind.")
        if kind == "card":
            number = digits(value)
            if not _CARD.fullmatch(number):
                raise ValueError("Not a card number.")
            entry = (number, card_text_mask(number))
            if entry not in self._card_seen:  # A set: a list scan made a full Wallet's build O(n^2).
                self._card_seen.add(entry)
                self._cards.append(entry)
            return True
        if not text or len(value) < MIN_TEXT:
            return False
        fold = kind == "username"
        entry = (value, SECRET_MASK, fold)
        if entry not in self._exact_seen:
            self._exact_seen.add(entry)
            self._exact.append(entry)
            self._ordered = None
        return True

    def add_field(self, key: Hashable) -> None:
        self._fields.add(key)

    def field_masked(self, key: Hashable) -> bool:
        return key in self._fields

    def field_text(self, key: Hashable, text: str) -> str:
        return FIELD_MASK if key in self._fields else text

    def add_window(self, handle: int) -> None:
        self._windows.add(handle)

    def window_masked(self, handle: int) -> bool:
        return handle in self._windows

    def masked_fields(self) -> list[Hashable]:
        return list(self._fields)

    def masked_windows(self) -> list[int]:
        return list(self._windows)

    def mask(self, text: str) -> str:
        """The text with every held value replaced by its mask. Idempotent."""
        if not isinstance(text, str):
            raise TypeError("Only text can be masked.")
        out = text
        for number, mask in self._cards:
            out = self._pattern(number, False, card=True).sub(lambda _match, mask=mask: mask, out)
        if self._ordered is None:
            self._ordered = [
                (value, mask, fold, _ascii_fold(value) if fold else None)
                for value, mask, fold in sorted(self._exact, key=lambda item: -len(item[0]))
            ]
        lowered: str | None = None
        for value, mask, fold, folded in self._ordered:
            # The same replacements, in the same order, as one re.sub per value: a value that is
            # surely not in the text (as it is after the longer values went) is skipped without a
            # regex. A case-folded value written in ASCII letters can only match ASCII letters and
            # the four characters of _TO_ASCII, so it is looked for in the text mapped the same way;
            # any other case-folded value can only match non-ASCII text, where its pattern decides.
            if not fold:
                found = value in out
            elif folded is not None:
                if lowered is None:
                    lowered = out.translate(_TO_ASCII).lower()
                found = folded in lowered
            else:
                found = not out.isascii()
            if found:
                masked = self._pattern(value, fold).sub(lambda _match, mask=mask: mask, out)
                if masked != out:
                    out, lowered = masked, None
        return out

    def _pattern(self, value: str, fold: bool, *, card: bool = False) -> re.Pattern[str]:
        key = (value, fold, card)
        pattern = self._patterns.get(key)
        if pattern is None:
            if card:
                pattern = re.compile(_SEPARATED.join(re.escape(ch) for ch in value))
            else:
                pattern = re.compile(re.escape(value), re.IGNORECASE if fold else 0)
            self._patterns[key] = pattern
        return pattern

    def hits(self, text: str) -> bool:
        return self.mask(text) != text

    def clear(self) -> None:
        self._exact.clear()
        self._cards.clear()
        self._exact_seen.clear()
        self._card_seen.clear()
        self._ordered = None
        self._patterns.clear()
        self._fields.clear()
        self._windows.clear()

    def __repr__(self) -> str:
        return "<Wallet redactor>"
