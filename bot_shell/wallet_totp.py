"""Two-factor codes in the Wallet (round 06, WALLETTOTP): RFC 6238 time codes for a login.

A login may hold a setup key: base32 text, or an otpauth:// link as a site's QR code gives it. The
Wallet keeps the secret encrypted, like a password; the model never receives it or a code. This
module is pure: no Windows calls, no network, no logging. parse() reads what a person pasted and
refuses anything it can't read with one fixed text that never repeats the input. code_at() gives the
code for a time (RFC 4226 truncation over HMAC, RFC 6238 time steps); the RFC's Appendix B vectors
are the tests (tests/security/test_wallet_totp_06.py).

Only the type "totp" is accepted. The link's label and issuer are not kept: they name the site, and
the Wallet already holds that as the item's own label and sites.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

REFUSED = "That isn't a two-factor setup key or an otpauth:// link."
ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
DIGITS = (6, 8)
DEFAULT_DIGITS = 6
DEFAULT_PERIOD = 30
DEFAULT_ALGORITHM = "SHA1"
PERIOD_RANGE = (15, 120)  # Seconds per code: 30 is the usual one, some sites use 60.
SECRET_BYTES = (10, 64)  # 80 to 512 bits: a shorter key is refused, a longer one is not a key.
TEXT_LIMIT = 1024  # The longest text pasted; a link is well under it.
KEYS = frozenset({"secret", "algorithm", "digits", "period"})
_BASE32 = re.compile(r"[A-Z2-7]+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _refuse() -> ValueError:
    return ValueError(REFUSED)


def _secret(text: str) -> str:
    """The base32 key as stored: upper case, spaces out, no padding. Refused when it isn't base32 or
    its length is outside SECRET_BYTES."""
    if not text.isascii():  # .upper() would turn a look-alike (U+0131) into a base32 letter.
        raise _refuse()
    key = re.sub(r"\s+", "", text).upper().rstrip("=")
    if not key or not _BASE32.fullmatch(key):
        raise _refuse()
    padded = key + "=" * (-len(key) % 8)
    try:
        raw = base64.b32decode(padded)
    except (binascii.Error, ValueError):
        raise _refuse() from None
    if not SECRET_BYTES[0] <= len(raw) <= SECRET_BYTES[1]:
        raise _refuse()
    return key


def _number(text: str, allowed: tuple[int, ...] | range) -> int:
    # Plain digits only: "08" is not written as a number here (no leading zero).
    if not text.isdecimal() or len(text) > 3 or text != str(int(text)) or int(text) not in allowed:
        raise _refuse()
    return int(text)


def _link(text: str) -> dict[str, Any]:
    """An otpauth:// link: type totp, a secret, and optional algorithm, digits and period."""
    parts = urlsplit(text)
    if parts.scheme.lower() != "otpauth" or parts.netloc.lower() != "totp":
        raise _refuse()
    query = parse_qs(parts.query, keep_blank_values=True, strict_parsing=False)
    if any(len(values) != 1 for values in query.values()):
        raise _refuse()  # A repeated parameter is ambiguous: refused, not guessed.
    if "secret" not in query:
        raise _refuse()
    algorithm = query.get("algorithm", [DEFAULT_ALGORITHM])[0].upper()
    if algorithm not in ALGORITHMS:
        raise _refuse()
    digits = _number(query.get("digits", [str(DEFAULT_DIGITS)])[0], DIGITS)
    period = _number(
        query.get("period", [str(DEFAULT_PERIOD)])[0],
        range(PERIOD_RANGE[0], PERIOD_RANGE[1] + 1),
    )
    return {
        "secret": _secret(query["secret"][0]),
        "algorithm": algorithm,
        "digits": digits,
        "period": period,
    }


def parse(value: Any) -> dict[str, Any]:
    """The stored form of a setup key or link: {secret, algorithm, digits, period}. A value that is
    not text, is too long, has control characters, or is not a key the rules above allow raises
    ValueError with REFUSED. Nothing of the input is repeated."""
    if not isinstance(value, str) or len(value) > TEXT_LIMIT or _CONTROL.search(value):
        raise _refuse()
    text = value.strip()
    if not text:
        raise _refuse()
    if "://" in text:
        return _link(text)
    return {
        "secret": _secret(text),
        "algorithm": DEFAULT_ALGORITHM,
        "digits": DEFAULT_DIGITS,
        "period": DEFAULT_PERIOD,
    }


def checked_stored(stored: Any) -> dict[str, Any]:
    """A stored value read back from the Wallet's file: the same rules as parse(), on the stored
    keys only. Raises ValueError for anything else."""
    if not isinstance(stored, dict) or set(stored) != KEYS:
        raise _refuse()
    if not isinstance(stored["secret"], str):
        raise _refuse()
    secret = _secret(stored["secret"])
    if (
        secret != stored["secret"]
        or stored["algorithm"] not in ALGORITHMS
        or type(stored["digits"]) is not int
        or stored["digits"] not in DIGITS
        or type(stored["period"]) is not int
        or not PERIOD_RANGE[0] <= stored["period"] <= PERIOD_RANGE[1]
    ):
        raise _refuse()
    return {
        "secret": secret,
        "algorithm": stored["algorithm"],
        "digits": stored["digits"],
        "period": stored["period"],
    }


def _key(secret: str) -> bytes:
    return base64.b32decode(secret + "=" * (-len(secret) % 8))


def code_at(stored: dict[str, Any], at: float) -> str:
    """The code for one time (seconds since the epoch). RFC 6238: the counter is the time over the
    period; RFC 4226: HMAC over the counter, dynamic truncation, the last digits, zero-padded."""
    counter = int(at) // stored["period"]
    digest = hmac.new(
        _key(stored["secret"]), counter.to_bytes(8, "big"), ALGORITHMS[stored["algorithm"]]
    ).digest()
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % 10 ** stored["digits"]).zfill(stored["digits"])


def seconds_left(stored: dict[str, Any], at: float) -> int:
    """Whole seconds until the code at ``at`` stops being valid: 1 to the period."""
    return stored["period"] - int(at) % stored["period"]


def view(stored: dict[str, Any], at: float) -> dict[str, Any]:
    """What the page shows for a login's code: the code, its seconds left and its length. The key
    itself is never part of a view."""
    return {
        "code": code_at(stored, at),
        "seconds": seconds_left(stored, at),
        "digits": stored["digits"],
        "period": stored["period"],
    }
